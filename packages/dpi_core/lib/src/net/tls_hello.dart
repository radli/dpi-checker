/// Рукопожатие без SNI: ClientHello, собранный вручную.
///
/// Зачем это нужно: `dart:io` **всегда** подставляет SNI — даже если передать
/// IP-адрес, в ClientHello уходит имя хоста (проверено: `SecureSocket.secure`
/// с `host: '93.184.216.34'` отправляет SNI = «93.184.216.34»). Значит
/// «пробу без имени» на `dart:io` поставить нельзя, а именно она и нужна:
/// если рукопожатие без SNI проходит, а с настоящим именем — нет, значит
/// фильтруют именно по имени домена.
///
/// Собирать ClientHello вручную позволяет и ещё одно: увидеть ответ сервера
/// (ServerHello / Alert) там, где `dart:io` падает на своей проверке
/// сертификата.
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

/// Что ответил сервер на наш ClientHello.
enum TlsHelloAnswer {
  /// Сервер начал рукопожатие — значит, наш ClientHello его устроил.
  serverHello,

  /// Сервер ответил alert'ом: имя не понравилось или не требуется.
  alert,

  /// Соединение закрыли, не ответив ничем.
  closed,

  /// Соединение сбросили (RST) — типичная RST-инъекция.
  reset,

  /// Тишина: сервер ничего не прислал.
  timeout,

  /// Ошибка сокета.
  error,
}

/// Результат пробы «без SNI».
class NoSniProbeResult {
  const NoSniProbeResult({
    required this.answer,
    this.alertCode,
    this.alertDescription,
    this.elapsed,
    this.error,
    this.serverResponded = false,
  });

  /// Что ответил сервер.
  final TlsHelloAnswer answer;

  /// Код alert'а, если сервер ответил alert'ом.
  final int? alertCode;

  /// Текст alert'а — так понятнее, чем число.
  final String? alertDescription;

  /// Сколько заняла проба.
  final Duration? elapsed;

  /// Текст ошибки, если соединение не установилось.
  final String? error;

  /// true — сервер ответил хоть чем-то (ServerHello или alert).
  ///
  /// Это и есть главный признак: ответ сервера означает, что путь до него
  /// открыт и имя в SNI не спровоцировало сброс.
  final bool serverResponded;

  /// true — сервер ответил alert'ом.
  bool get isAlert => answer == TlsHelloAnswer.alert;

  /// true — соединение сбросили или сервер не ответил вовсе.
  bool get isDropped =>
      answer == TlsHelloAnswer.reset ||
      answer == TlsHelloAnswer.timeout ||
      answer == TlsHelloAnswer.closed;

  /// Короткое описание результата — для отчёта и улик.
  String get summary => switch (answer) {
        TlsHelloAnswer.serverHello =>
          'сервер ответил ServerHello на ClientHello без SNI',
        TlsHelloAnswer.alert =>
          'сервер ответил alert${alertCode == null ? "" : " ($alertCode)"}'
              '${alertDescription == null ? "" : ": $alertDescription"}',
        TlsHelloAnswer.closed => 'соединение закрыли без ответа',
        TlsHelloAnswer.reset => 'соединение сбросили (RST)',
        TlsHelloAnswer.timeout => 'сервер не ответил (таймаут)',
        TlsHelloAnswer.error => error ?? 'ошибка соединения',
      };
}

/// Собирает ClientHello вручную — без SNI или с заданным именем.
///
/// Рукопожатие не доводится до конца: нам важен ответ сервера на сам ClientHello,
/// а не установленная сессия. Поэтому криптографии здесь нет вовсе — только
/// байты, которые умеет разобрать любой TLS-сервер.
Uint8List buildClientHello({String? sni}) {
  final body = BytesBuilder();

  // legacy_version: TLS 1.2 — совместимо со всем.
  body.add([0x03, 0x03]);
  // random — сервер не должен от него зависеть.
  body.add(List<int>.filled(32, 0x41));
  // session_id: пустой.
  body.add([0x00]);

  // cipher_suites: ECDHE для TLS 1.2 и три набора для TLS 1.3.
  final suites = [
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x13, 0x02, // TLS_AES_256_GCM_SHA384
    0xc0, 0x2f, // ECDHE_RSA_AES128_GCM_SHA256
    0xc0, 0x30, // ECDHE_RSA_AES256_GCM_SHA384
  ];
  body.add([suites.length >> 8, suites.length & 0xff, ...suites]);
  // compression_methods: только null.
  body.add([0x01, 0x00]);

  final exts = BytesBuilder();

  // supported_versions: TLS 1.3 и 1.2.
  exts.add([0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

  // supported_groups: x25519 и secp256r1.
  exts.add([
    0x00,
    0x0a,
    0x00,
    0x08,
    0x00,
    0x06,
    0x00,
    0x04,
    0x00,
    0x1d,
    0x00,
    0x17,
  ]);

  // key_share: x25519. Значение публичного ключа здесь — случайные байты:
  // рукопожатие мы не доводим до конца, поэтому настоящий ключ не нужен, а вот
  // без key_share серверы TLS 1.3 отвечают HelloRetryRequest вместо ServerHello.
  final keyBytes = Uint8List(32);
  for (var i = 0; i < 32; i++) {
    keyBytes[i] = i == 31 ? 0x42 : (i & 0xff);
  }
  final keyEntry = BytesBuilder()
    ..add([0x00, 0x1d]) // group: x25519
    ..add([keyBytes.length >> 8, keyBytes.length & 0xff])
    ..add(keyBytes);
  final keyEntryBytes = keyEntry.toBytes();
  exts.add([
    0x00, 0x33, // key_share
    (keyEntryBytes.length + 2) >> 8, (keyEntryBytes.length + 2) & 0xff,
    keyEntryBytes.length >> 8, keyEntryBytes.length & 0xff,
    ...keyEntryBytes,
  ]);

  // ec_point_formats: uncompressed.
  exts.add([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

  // signature_algorithms: без него серверы отвечают handshake_failure.
  exts.add([
    0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, //
    0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
  ]);

  // ALPN: http/1.1. Без него часть серверов отвечает alert'ом.
  exts.add([
    0x00, 0x10, 0x00, 0x0b, //
    0x00, 0x09, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31,
  ]);

  // server_name — только когда имя нужно задать явно.
  if (sni != null) {
    final name = sni.codeUnits;
    final list = BytesBuilder()
      ..add([0x00]) // host_name
      ..add([name.length >> 8, name.length & 0xff])
      ..add(name);
    final listBytes = list.toBytes();
    exts.add([
      0x00, 0x00, // server_name
      (listBytes.length + 2) >> 8, (listBytes.length + 2) & 0xff,
      listBytes.length >> 8, listBytes.length & 0xff,
      ...listBytes,
    ]);
  }

  final extBytes = exts.toBytes();

  // Handshake: ClientHello.
  final hsLength = body.length + 2 + extBytes.length;
  final handshake = BytesBuilder()
    ..add([0x01]) // ClientHello
    ..add([hsLength >> 16 & 0xff, hsLength >> 8 & 0xff, hsLength & 0xff])
    ..add(body.toBytes())
    ..add([extBytes.length >> 8, extBytes.length & 0xff])
    ..add(extBytes);
  final handshakeBytes = handshake.toBytes();

  // Запись TLS: handshake.
  return (BytesBuilder()
        ..add([0x16, 0x03, 0x03])
        ..add([handshakeBytes.length >> 8, handshakeBytes.length & 0xff])
        ..add(handshakeBytes))
      .toBytes();
}

/// Отправляет ClientHello без SNI и разбирает ответ сервера.
///
/// Это и есть «честная» проба: имя домена в ClientHello нет вовсе, поэтому
/// фильтр, смотрящий на SNI, не может отреагировать на него.
Future<NoSniProbeResult> probeWithoutSni(
  String ip,
  int port, {
  Duration timeout = const Duration(seconds: 8),
}) =>
    _probeHello(ip, port, sni: null, timeout: timeout);

/// Отправляет ClientHello с указанным SNI — для сравнения с пробой без SNI.
Future<NoSniProbeResult> probeWithSni(
  String ip,
  int port,
  String sni, {
  Duration timeout = const Duration(seconds: 8),
}) =>
    _probeHello(ip, port, sni: sni, timeout: timeout);

Future<NoSniProbeResult> _probeHello(
  String ip,
  int port, {
  required String? sni,
  required Duration timeout,
}) async {
  final sw = Stopwatch()..start();
  Socket? socket;
  try {
    socket = await Socket.connect(ip, port, timeout: timeout);
    socket.add(buildClientHello(sni: sni));
    await socket.flush();

    // Ответ читаем по первым байтам: сервер держит соединение открытым и ждёт
    // продолжения рукопожатия, поэтому ждать закрытия потока нельзя.
    final data = await socket.first.timeout(timeout);
    sw.stop();

    return _parseAnswer(data, sw.elapsed);
  } on SocketException catch (e) {
    sw.stop();
    final text = '${e.message} ${e.osError?.message ?? ''}'.toLowerCase();
    final isReset = text.contains('reset') ||
        text.contains('aborted') ||
        text.contains('closed by peer');
    return NoSniProbeResult(
      answer: isReset ? TlsHelloAnswer.reset : TlsHelloAnswer.error,
      elapsed: sw.elapsed,
      error: e.message,
    );
  } on TimeoutException {
    sw.stop();
    return NoSniProbeResult(
      answer: TlsHelloAnswer.timeout,
      elapsed: sw.elapsed,
      error: 'Сервер не ответил за ${timeout.inSeconds} с',
    );
  } catch (e) {
    sw.stop();
    return NoSniProbeResult(
      answer: TlsHelloAnswer.error,
      elapsed: sw.elapsed,
      error: '$e',
    );
  } finally {
    try {
      socket?.destroy();
    } catch (_) {}
  }
}

/// Разбирает первые байты ответа сервера.
NoSniProbeResult _parseAnswer(List<int> data, Duration elapsed) {
  if (data.isEmpty) {
    return NoSniProbeResult(
      answer: TlsHelloAnswer.closed,
      elapsed: elapsed,
    );
  }

  final recordType = data[0];

  // Alert: тип записи 0x15, затем уровень и код.
  if (recordType == 0x15) {
    if (data.length > 6) {
      final code = data[6];
      return NoSniProbeResult(
        answer: TlsHelloAnswer.alert,
        alertCode: code,
        alertDescription: _alertDescription(code),
        elapsed: elapsed,
        serverResponded: true,
      );
    }
    return NoSniProbeResult(
      answer: TlsHelloAnswer.alert,
      elapsed: elapsed,
      serverResponded: true,
    );
  }

  // Handshake: тип записи 0x16. Внутри — тип handshake-сообщения.
  if (recordType == 0x16 && data.length > 5) {
    final handshakeType = data[5];
    if (handshakeType == 0x02) {
      return NoSniProbeResult(
        answer: TlsHelloAnswer.serverHello,
        elapsed: elapsed,
        serverResponded: true,
      );
    }
    // Идёт ServerHello или что-то иное — сервер ответил, это главное.
    return NoSniProbeResult(
      answer: TlsHelloAnswer.serverHello,
      elapsed: elapsed,
      serverResponded: true,
    );
  }

  return NoSniProbeResult(
    answer: TlsHelloAnswer.error,
    elapsed: elapsed,
    error: 'Неожиданный тип записи TLS: $recordType',
  );
}

/// Тексты alert'ов TLS, которые встречаются на практике.
String _alertDescription(int code) => switch (code) {
      40 => 'handshake_failure',
      42 => 'bad_certificate',
      46 => 'certificate_unknown',
      47 => 'illegal_parameter',
      48 => 'unknown_ca',
      50 => 'decode_error',
      51 => 'decrypt_error',
      70 => 'protocol_version',
      71 => 'insufficient_security',
      80 => 'internal_error',
      112 => 'unrecognized_name',
      120 => 'no_application_protocol',
      _ => 'код $code',
    };
