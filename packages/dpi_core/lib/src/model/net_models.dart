/// Модели сетевых проб: TCP, TLS, HTTP и этапов проверки сайта.
library;

import 'dns_models.dart';
import 'verdict.dart';

/// Исход TCP-соединения.
enum TcpOutcome {
  /// Соединение установлено.
  connected,

  /// Соединение отклонено (RST).
  refused,

  /// Таймаут — порт не отвечает (типичный признак блокировки по IP).
  timeout,

  /// Ошибка сети (нет маршрута, DNS-ошибка и т.п.).
  error,
}

/// Результат TCP-пробы.
class TcpResult {
  const TcpResult({
    required this.host,
    required this.port,
    required this.outcome,
    this.latency,
    this.error,
    this.errorCode,
    this.resetImmediately = false,
  });

  final String host;
  final int port;
  final TcpOutcome outcome;
  final Duration? latency;
  final String? error;

  /// Машиночитаемый код ошибки из SocketException.
  final int? errorCode;

  /// true — соединение принято, но сразу пришёл RST (сигнатура инъекции).
  final bool resetImmediately;

  bool get isConnected => outcome == TcpOutcome.connected;
}

/// Какой SNI мы подставляли в TLS-рукопожатие.
enum SniMode {
  /// Настоящее имя — как это делает браузер.
  real,

  /// Случайное имя: handshake проходит, если фильтруют только по «настоящему» имени.
  random,

  /// Без SNI: в ClientHello имени нет вовсе.
  ///
  /// Handshake проходит, если фильтруют только по имени домена. Проба
  /// собирает ClientHello вручную: `dart:io` всегда подставляет SNI, даже
  /// если передать IP-адрес.
  none,
}

/// Результат TLS-рукопожатия.
class TlsResult {
  const TlsResult({
    required this.host,
    required this.sniMode,
    required this.success,
    this.serverName,
    this.subject,
    this.issuer,
    this.validFrom,
    this.validTo,
    this.cipherSuite,
    this.handshakeTime,
    this.error,
    this.errorKind,
    this.sanNames = const [],
  });

  final String host;
  final SniMode sniMode;
  final bool success;

  /// SNI, фактически отправленный в ClientHello.
  final String? serverName;

  /// Subject сертификата.
  final String? subject;

  /// Issuer сертификата — главный признак MITM.
  final String? issuer;
  final DateTime? validFrom;
  final DateTime? validTo;
  final String? cipherSuite;
  final Duration? handshakeTime;
  final String? error;

  /// Классификация ошибки: handshakeFailed / reset / timeout / certMismatch.
  final TlsErrorKind? errorKind;

  /// Имена из subjectAltName — там живёт настоящее имя домена.
  final List<String> sanNames;

  /// Subject содержит ожидаемое имя хоста.
  ///
  /// Проверяем в первую очередь subjectAltName: там живёт настоящее имя
  /// домена. CN (`subject`) — запасной вариант: у многих сайтов он указывает
  /// на совершенно другой домен, и опора только на CN даёт ложные срабатывания.
  bool subjectMatches(String host) {
    final h = host.toLowerCase();
    if (sanNames.isNotEmpty) {
      return sanNames.any((name) => _hostEquals(name.toLowerCase(), h));
    }
    final s = subject;
    if (s == null) return false;
    final normalized = s.toLowerCase();
    return normalized.contains('cn=$h') ||
        normalized.contains('cn=*.${h.split('.').skip(1).join('.')}');
  }

  /// Сравнивает имя из сертификата с проверяемым хостом.
  static bool _hostEquals(String fromCertificate, String host) {
    if (fromCertificate == host) return true;
    if (!fromCertificate.startsWith('*.')) return false;
    // Wildcard покрывает ровно один Label: *.example.com подходит для
    // a.example.com, но не для a.b.example.com.
    final suffix = fromCertificate.substring(1);
    if (!host.endsWith(suffix)) return false;
    final left = host.substring(0, host.length - suffix.length);
    return !left.contains('.');
  }
}

/// Классификация ошибок TLS.
enum TlsErrorKind {
  handshakeFailed,
  connectionReset,
  timeout,
  certificateMismatch,
  unknown,
}

/// HTTP-ответ.
class HttpResult {
  const HttpResult({
    required this.url,
    this.statusCode,
    this.finalUrl,
    this.redirects = const [],
    this.headers = const {},
    this.bodySnippet,
    this.bodyLength,
    this.timeToFirstByte,
    this.totalTime,
    this.error,
    this.blockPageMarker,
  });

  final String url;
  final int? statusCode;
  final String? finalUrl;
  final List<String> redirects;
  final Map<String, String> headers;

  /// Первые ~300 символов тела — чтобы распознать заглушку.
  final String? bodySnippet;
  final int? bodyLength;
  final Duration? timeToFirstByte;
  final Duration? totalTime;
  final String? error;

  /// Найденный маркер страницы-заглушки.
  final String? blockPageMarker;

  bool get isSuccess =>
      statusCode != null && statusCode! >= 200 && statusCode! < 400;
}

/// Этап конвейера проверки.
enum ProbeStage {
  dns('DNS'),
  tcp('TCP'),
  tls('TLS'),
  http('HTTP');

  const ProbeStage(this.label);

  final String label;
}

/// Итог одного этапа.
class StageResult {
  const StageResult({
    required this.stage,
    required this.ok,
    this.detail,
    this.duration,
    this.error,
  });

  final ProbeStage stage;
  final bool ok;
  final String? detail;
  final Duration? duration;
  final String? error;

  /// Стадия «предупреждение»: этап прошёл, но есть подозрение.
  bool get isWarning => ok && detail != null && detail!.isNotEmpty;
}

/// Итог проверки одного сайта.
class SiteCheckResult {
  const SiteCheckResult({
    required this.url,
    required this.host,
    required this.checkedAt,
    this.resolvedAddresses = const [],
    this.systemAddresses = const [],
    this.referenceAddresses = const [],
    this.dnsComparison,
    this.stages = const [],
    this.tlsResults = const [],
    this.httpResult,
    this.controlReachable,
    this.controlResolved,
    this.verdict,
  });

  final String url;
  final String host;
  final DateTime checkedAt;

  /// Адреса, к которым реально подключались.
  final List<String> resolvedAddresses;

  /// Что вернул системный резолвер (то, что увидит браузер).
  final List<String> systemAddresses;

  /// Что вернул эталонный DoH-резолвер.
  final List<String> referenceAddresses;

  final DnsComparison? dnsComparison;
  final List<StageResult> stages;
  final List<TlsResult> tlsResults;
  final HttpResult? httpResult;

  /// true — контрольный сайт доступен (значит, сеть в принципе работает).
  final bool? controlReachable;

  /// true — контрольный домен резолвится локальным DNS.
  ///
  /// Это ключевой признак: если контрольный домен резолвится, а проверяемый —
  /// нет, значит блокируют именно его. Если не резолвится ни один, сломана
  /// работа DNS целиком, и о блокировке сайта говорить нельзя.
  final bool? controlResolved;

  final Verdict? verdict;

  bool get isOk => stages.every((s) => s.ok);

  StageResult? stageOf(ProbeStage stage) {
    for (final s in stages) {
      if (s.stage == stage) return s;
    }
    return null;
  }
}
