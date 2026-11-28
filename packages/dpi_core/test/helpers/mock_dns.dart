/// Мок-серверы DNS для тестов: отвечает подделанными пакетами.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Запись в раздел ANSWER.
class MockAnswer {
  const MockAnswer({
    required this.type,
    required this.data,
    this.ttl = 300,
  });

  final int type;
  final String data;
  final int ttl;
}

/// Собирает DNS-ответ вручную (для тестов).
Uint8List buildDnsResponse({
  required int id,
  required String qname,
  int qtype = 1,
  int rcode = 0,
  bool truncated = false,
  List<MockAnswer> answers = const [],
}) {
  final out = BytesBuilder();
  var flags = 0x8000 | 0x0100 | 0x0080; // QR + RD + RA
  if (truncated) flags |= 0x0200;
  flags |= rcode & 0x0f;

  out.add([
    (id >> 8) & 0xff,
    id & 0xff,
    (flags >> 8) & 0xff,
    flags & 0xff,
    0x00,
    0x01, // QDCOUNT
    (answers.length >> 8) & 0xff,
    answers.length & 0xff, // ANCOUNT
    0x00,
    0x00, // NSCOUNT
    0x00,
    0x00, // ARCOUNT
  ]);

  _encodeName(out, qname);
  out.add([(qtype >> 8) & 0xff, qtype & 0xff, 0x00, 0x01]);

  for (final answer in answers) {
    out.add([0xC0, 0x0C]); // указатель на имя из вопроса
    out.add([(answer.type >> 8) & 0xff, answer.type & 0xff, 0x00, 0x01]);
    out.add([
      (answer.ttl >> 24) & 0xff,
      (answer.ttl >> 16) & 0xff,
      (answer.ttl >> 8) & 0xff,
      answer.ttl & 0xff,
    ]);

    final rdata = BytesBuilder();
    switch (answer.type) {
      case 1: // A
        rdata.add(answer.data.split('.').map(int.parse).toList());
        break;
      case 28: // AAAA
        rdata.add(InternetAddress(answer.data).rawAddress);
        break;
      case 5: // CNAME
        _encodeName(rdata, answer.data);
        break;
      default:
        rdata.add(utf8.encode(answer.data));
    }
    final bytes = rdata.toBytes();
    out.add([(bytes.length >> 8) & 0xff, bytes.length & 0xff]);
    out.add(bytes);
  }

  return out.toBytes();
}

void _encodeName(BytesBuilder out, String name) {
  for (final label in name.split('.')) {
    if (label.isEmpty) continue;
    final bytes = utf8.encode(label);
    out.addByte(bytes.length);
    out.add(bytes);
  }
  out.addByte(0);
}

/// Ответчик, который слушает UDP и TCP на одном порту.
///
/// Нужен, чтобы проверить фолбэк с UDP на TCP: клиент получает по UDP
/// ответ с флагом TC и обязан повторить запрос по TCP на тот же адрес.
class MockDnsServer {
  MockDnsServer._(this._udp, this._tcp);

  final RawDatagramSocket _udp;
  final ServerSocket _tcp;

  /// Ответ по UDP.
  late final Uint8List Function(int id, String qname, int qtype) udpHandler;

  /// Ответ по TCP.
  late final Uint8List Function(int id, String qname, int qtype) tcpHandler;

  static Future<MockDnsServer> start({
    required Uint8List Function(int id, String qname, int qtype) udpHandler,
    Uint8List Function(int id, String qname, int qtype)? tcpHandler,
  }) async {
    final udp = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
    // TCP-сервер на том же порту: UDP и TCP — разные протоколы, конфликта нет.
    final tcp = await ServerSocket.bind(InternetAddress.loopbackIPv4, udp.port);
    final server = MockDnsServer._(udp, tcp);
    server.udpHandler = udpHandler;
    server.tcpHandler = tcpHandler ?? udpHandler;

    udp.listen((event) {
      if (event != RawSocketEvent.read) return;
      final dg = udp.receive();
      if (dg == null || dg.data.length < 12) return;
      final id = (dg.data[0] << 8) | dg.data[1];
      final qname = _readQname(dg.data);
      final qtype = _readQtype(dg.data);
      udp.send(server.udpHandler(id, qname, qtype), dg.address, dg.port);
    });

    tcp.listen((socket) async {
      final reader = _BufferedSocket(socket);
      try {
        final header = await reader.read(2);
        final length = (header[0] << 8) | header[1];
        final query = await reader.read(length);
        final id = (query[0] << 8) | query[1];
        final reply =
            server.tcpHandler(id, _readQname(query), _readQtype(query));
        socket.add([(reply.length >> 8) & 0xff, reply.length & 0xff]);
        socket.add(reply);
        await socket.flush();
      } catch (_) {
        // Клиент закрыл соединение или пришёл мусор — молча закрываем.
      } finally {
        socket.destroy();
      }
    });

    return server;
  }

  int get port => _udp.port;

  void close() {
    _udp.close();
    _tcp.close();
  }
}

/// Чтение из сокета с буфером: подписка одна, данные копятся в буфере.
class _BufferedSocket {
  _BufferedSocket(this._socket) {
    _socket.listen(
      _onData,
      onDone: _onDone,
      onError: (Object e) {
        final p = _pending;
        if (p != null && !p.isCompleted) {
          _pending = null;
          p.completeError(e);
        }
      },
    );
  }

  final Socket _socket;
  final List<int> _buffer = [];
  Completer<Uint8List>? _pending;
  int _need = 0;

  Future<Uint8List> read(int count) {
    if (_buffer.length >= count) {
      final chunk = Uint8List.fromList(_buffer.sublist(0, count));
      _buffer.removeRange(0, count);
      return Future<Uint8List>.value(chunk);
    }
    _need = count;
    _pending = Completer<Uint8List>();
    return _pending!.future;
  }

  void _onData(List<int> data) {
    _buffer.addAll(data);
    final p = _pending;
    if (p == null || p.isCompleted) return;
    if (_buffer.length >= _need) {
      final chunk = Uint8List.fromList(_buffer.sublist(0, _need));
      _buffer.removeRange(0, _need);
      _pending = null;
      p.complete(chunk);
    }
  }

  void _onDone() {
    final p = _pending;
    if (p != null && !p.isCompleted) {
      _pending = null;
      p.completeError(StateError('Соединение закрыто до получения данных'));
    }
  }
}

/// Читает имя из вопроса (без сжатия — так строят наши тестовые пакеты).
String _readQname(Uint8List data) {
  final labels = <String>[];
  var pos = 12;
  while (pos < data.length) {
    final len = data[pos++];
    if (len == 0) break;
    labels.add(utf8.decode(data.sublist(pos, pos + len)));
    pos += len;
  }
  return labels.join('.');
}

int _readQtype(Uint8List data) {
  if (data.length < 4) return 1;
  return (data[data.length - 4] << 8) | data[data.length - 3];
}
