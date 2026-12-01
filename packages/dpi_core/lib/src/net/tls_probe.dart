/// TLS-пробы с подменой SNI.
///
/// Ключевой приём: сравнить рукопожатие с настоящим именем, со случайным именем
/// и без SNI. Так отличается блокировка «по имени домена» от блокировки «по IP»
/// и от обычного сброса TLS.
library;

import 'dart:async';
import 'dart:io';
import 'dart:math';

import '../model/net_models.dart';
import 'certificate.dart';
import 'tls_hello.dart';

/// Имена, которые используем как «контроль» и как «случайное» SNI.
const _controlHost = 'example.com';

final _random = Random();

/// Проводит TLS-рукопожатие.
///
/// [sniMode] задаёт, какое имя уходит в ClientHello:
/// [SniMode.real] — настоящее имя хоста,
/// [SniMode.random] — случайное имя (фильтр по настоящему имени его пропустит),
/// [SniMode.none] — вовсе без имени (SNI не отправляется).
///
/// Про «без SNI» стоит сказать отдельно: `dart:io` не умеет не отправлять SNI —
/// даже при `host: '93.184.216.34'` имя уходит в ClientHello. Поэтому эта
/// проба собирает ClientHello вручную (см. `tls_hello.dart`).
Future<TlsResult> probeTls(
  String ip,
  int port, {
  required String host,
  SniMode sniMode = SniMode.real,
  Duration timeout = const Duration(seconds: 8),
}) async {
  if (sniMode == SniMode.none) {
    return _probeWithoutSni(ip, port, host: host, timeout: timeout);
  }

  final sw = Stopwatch()..start();
  Socket? raw;
  SecureSocket? secure;

  String? sni;
  switch (sniMode) {
    case SniMode.real:
      sni = host;
      break;
    case SniMode.random:
      sni = _randomHost();
      break;
    case SniMode.none:
      sni = null; // обработано выше
      break;
  }

  try {
    raw = await Socket.connect(ip, port, timeout: timeout);
    sw.stop();

    secure = await SecureSocket.secure(
      raw,
      host: sni,
      onBadCertificate: (cert) => true,
    ).timeout(timeout);

    final peer = secure.peerCertificate;
    return TlsResult(
      host: host,
      sniMode: sniMode,
      success: true,
      serverName: sni,
      subject: peer?.subject,
      issuer: peer?.issuer,
      validFrom: peer?.startValidity,
      validTo: peer?.endValidity,
      handshakeTime: sw.elapsed,
      sanNames: peer == null ? const [] : parseSubjectAltNames(peer.der),
    );
  } on HandshakeException catch (e) {
    sw.stop();
    return TlsResult(
      host: host,
      sniMode: sniMode,
      success: false,
      serverName: sni,
      handshakeTime: sw.elapsed,
      error: e.message,
      errorKind: TlsErrorKind.handshakeFailed,
    );
  } on SocketException catch (e) {
    sw.stop();
    final text = '${e.message} ${e.osError?.message ?? ''}'.toLowerCase();
    final isReset = text.contains('reset') ||
        text.contains('aborted') ||
        text.contains('closed by peer');
    return TlsResult(
      host: host,
      sniMode: sniMode,
      success: false,
      serverName: sni,
      handshakeTime: sw.elapsed,
      error: e.message,
      errorKind:
          isReset ? TlsErrorKind.connectionReset : TlsErrorKind.handshakeFailed,
    );
  } on TimeoutException {
    sw.stop();
    return TlsResult(
      host: host,
      sniMode: sniMode,
      success: false,
      serverName: sni,
      handshakeTime: sw.elapsed,
      error: 'Таймаут рукопожатия ${timeout.inMilliseconds} мс',
      errorKind: TlsErrorKind.timeout,
    );
  } catch (e) {
    sw.stop();
    return TlsResult(
      host: host,
      sniMode: sniMode,
      success: false,
      serverName: sni,
      handshakeTime: sw.elapsed,
      error: '$e',
      errorKind: TlsErrorKind.unknown,
    );
  } finally {
    try {
      secure?.destroy();
    } catch (_) {}
    try {
      raw?.destroy();
    } catch (_) {}
  }
}

/// Проба без SNI: ClientHello собирается вручную и отправляется в сокет.
///
/// Рукопожатие не доводится до конца — нам нужен ответ сервера на сам
/// ClientHello. Ответ (ServerHello или alert) означает, что путь до сервера
/// открыт: имя в SNI не спровоцировало сброс.
Future<TlsResult> _probeWithoutSni(
  String ip,
  int port, {
  required String host,
  required Duration timeout,
}) async {
  final result = await probeWithoutSni(ip, port, timeout: timeout);

  return TlsResult(
    host: host,
    sniMode: SniMode.none,
    success: result.serverResponded,
    serverName: null,
    handshakeTime: result.elapsed,
    error: result.serverResponded ? null : result.summary,
    errorKind: switch (result.answer) {
      TlsHelloAnswer.reset => TlsErrorKind.connectionReset,
      TlsHelloAnswer.timeout => TlsErrorKind.timeout,
      _ => TlsErrorKind.handshakeFailed,
    },
  );
}

String _randomHost() {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz';
  final buf = StringBuffer('random');
  for (var i = 0; i < 12; i++) {
    buf.write(alphabet[_random.nextInt(alphabet.length)]);
  }
  buf.write('.example.com');
  return buf.toString();
}

/// Контрольный домен: должен открываться в любой не заблокированной сети.
const controlHost = _controlHost;
