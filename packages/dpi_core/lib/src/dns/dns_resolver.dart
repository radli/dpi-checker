/// Отправка DNS-запросов к произвольным резолверам по UDP и TCP.
library;

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../model/dns_models.dart';
import 'dns_message.dart';

/// Исключение сетевой ошибки DNS-пробы.
class DnsProbeException implements Exception {
  const DnsProbeException(this.message, {this.timeout = false});

  final String message;
  final bool timeout;

  @override
  String toString() => 'DnsProbeException: $message';
}

/// Отправляет запрос резолверу [server] и возвращает разобранный ответ.
Future<DnsResponse> queryDnsServer(
  DnsServer server,
  String host, {
  int type = DnsType.a,
  Duration timeout = const Duration(seconds: 5),
  Random? random,
}) async {
  final rnd = random ?? Random();
  final id = rnd.nextInt(0x10000);
  final query = encodeDnsQuery(host, type, id);
  final sw = Stopwatch()..start();

  try {
    final message = await _exchangeUdp(server, query, id, timeout);
    if (message.truncated) {
      // Ответ не влез в UDP — повторяем по TCP (RFC 1035 §4.2.1).
      final tcpMessage = await _exchangeTcp(server, query, timeout);
      return _toResponse(server, DnsTransport.tcp, tcpMessage, sw);
    }
    return _toResponse(server, DnsTransport.udp, message, sw);
  } on DnsProbeException {
    rethrow;
  } on SocketException catch (e) {
    throw DnsProbeException(
      'Сокет: ${e.message}${e.osError != null ? ' (${e.osError!.message})' : ''}',
    );
  } on TimeoutException {
    throw DnsProbeException('Таймаут ${timeout.inMilliseconds} мс',
        timeout: true);
  }
}

DnsResponse _toResponse(
  DnsServer server,
  DnsTransport transport,
  DnsMessage message,
  Stopwatch sw,
) {
  final ttl = minimumTtl(message);
  return DnsResponse(
    server: server.displayName,
    transport: transport,
    rcode: message.rcode,
    answers: message.answers,
    cnameChain: extractCnameChain(message),
    questions: message.questions,
    authorities: message.authorities,
    ttl: ttl,
    truncated: message.truncated,
    authoritative: message.authoritative,
    recursionAvailable: message.recursionAvailable,
    latency: sw.elapsed,
  );
}

Future<DnsMessage> _exchangeUdp(
  DnsServer server,
  Uint8List query,
  int id,
  Duration timeout,
) async {
  final socket = await RawDatagramSocket.bind(
    InternetAddress.anyIPv4,
    0,
  );
  final completer = Completer<DnsMessage>();
  Timer? timer;

  void completeError(Object error) {
    if (!completer.isCompleted) completer.completeError(error);
  }

  socket.listen(
    (event) {
      if (event == RawSocketEvent.read) {
        final dg = socket.receive();
        if (dg == null) return;
        if (dg.data.length < 12) return;
        final responseId = (dg.data[0] << 8) | dg.data[1];
        if (responseId != id) return; // чужой/старый ответ — игнорируем
        try {
          final message = decodeDnsMessage(dg.data);
          if (!completer.isCompleted) completer.complete(message);
        } on FormatException catch (e) {
          completeError(
              DnsProbeException('Некорректный DNS-ответ: ${e.message}'));
        }
      } else if (event == RawSocketEvent.closed) {
        completeError(const DnsProbeException('UDP-сокет закрыт до ответа'));
      }
    },
    onError: (Object e) => completeError(DnsProbeException('UDP: $e')),
    cancelOnError: true,
  );

  timer = Timer(timeout, () {
    completeError(DnsProbeException('Таймаут ${timeout.inMilliseconds} мс',
        timeout: true));
  });

  try {
    socket.send(
      query,
      InternetAddress(server.host, type: InternetAddressType.IPv4),
      server.port,
    );
    return await completer.future;
  } finally {
    timer.cancel();
    socket.close();
  }
}

Future<DnsMessage> _exchangeTcp(
  DnsServer server,
  Uint8List query,
  Duration timeout,
) async {
  final socket =
      await Socket.connect(server.host, server.port, timeout: timeout);
  try {
    final length = Uint8List(2)
      ..[0] = (query.length >> 8) & 0xff
      ..[1] = query.length & 0xff;
    socket.add(length);
    socket.add(query);
    await socket.flush();

    final reader = _SocketReader(socket);
    final lenBytes = await reader.read(2, timeout);
    final respLength = (lenBytes[0] << 8) | lenBytes[1];
    if (respLength <= 0 || respLength > 65535) {
      throw const DnsProbeException('Некорректная длина TCP-DNS-ответа');
    }
    final body = await reader.read(respLength, timeout);
    return decodeDnsMessage(body);
  } finally {
    socket.destroy();
  }
}

/// Чтение из сокета с буфером.
///
/// Поток `Socket` — одноразовый: подписаться на него можно только один раз,
/// поэтому длину и тело ответа читаем одной подпиской, пополняя буфер.
class _SocketReader {
  _SocketReader(this._socket) {
    _socket.listen(
      _onData,
      onDone: _onDone,
      onError: (Object e) => _fail(DnsProbeException('TCP: $e')),
      cancelOnError: true,
    );
  }

  final Socket _socket;
  final List<int> _buffer = [];
  Completer<Uint8List>? _pending;
  int _need = 0;
  Timer? _timer;

  Future<Uint8List> read(int count, Duration timeout) {
    if (_buffer.length >= count) {
      final chunk = Uint8List.fromList(_buffer.sublist(0, count));
      _buffer.removeRange(0, count);
      return Future<Uint8List>.value(chunk);
    }
    _need = count;
    final completer = Completer<Uint8List>();
    _pending = completer;
    _timer?.cancel();
    _timer = Timer(timeout, () {
      _fail(DnsProbeException('Таймаут ${timeout.inMilliseconds} мс',
          timeout: true));
    });
    return completer.future;
  }

  void _onData(List<int> data) {
    _buffer.addAll(data);
    final completer = _pending;
    if (completer == null || completer.isCompleted) return;
    if (_buffer.length >= _need) {
      final chunk = Uint8List.fromList(_buffer.sublist(0, _need));
      _buffer.removeRange(0, _need);
      _pending = null;
      _timer?.cancel();
      completer.complete(chunk);
    }
  }

  void _onDone() {
    _fail(const DnsProbeException('Соединение закрыто до получения данных'));
  }

  void _fail(Object error) {
    final completer = _pending;
    _timer?.cancel();
    _pending = null;
    if (completer != null && !completer.isCompleted) {
      completer.completeError(error);
    }
  }
}
