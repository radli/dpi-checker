import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

void main() {
  const classifier = DpiClassifier();

  TcpResult tcp({required bool ok, TcpOutcome outcome = TcpOutcome.connected}) {
    return TcpResult(
      host: '93.184.216.34',
      port: 443,
      outcome: outcome,
      latency: const Duration(milliseconds: 20),
    );
  }

  TlsResult tls({
    required SniMode mode,
    bool success = false,
    String? issuer,
    String? subject,
    TlsErrorKind? errorKind,
  }) {
    return TlsResult(
      host: 'example.com',
      sniMode: mode,
      success: success,
      issuer: issuer,
      subject: subject,
      error: success ? null : 'сброс',
      errorKind: success ? null : (errorKind ?? TlsErrorKind.handshakeFailed),
    );
  }

  group('Вердикт', () {
    test('чистая сеть: всё работает', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(
              mode: SniMode.real,
              success: true,
              issuer: 'Let\'s Encrypt',
              subject: 'CN=example.com'),
        ],
        httpResult:
            const HttpResult(url: 'https://example.com', statusCode: 200),
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.none);
      expect(verdict.isClean, isTrue);
      expect(verdict.findings, isEmpty);
    });

    test('фильтрация по SNI: настоящее имя падает, случайное проходит', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(mode: SniMode.real, errorKind: TlsErrorKind.connectionReset),
          tls(mode: SniMode.random, success: true),
        ],
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.sniBlocked);
      expect(verdict.confidence, greaterThan(0.7));
      expect(
        verdict.findings.first.evidence.join(' '),
        contains('случайный'),
        reason:
            'в доказательстве должно быть видно, что со случайным именем прошло',
      );
    });

    test('тот же вывод, если handshake проходит без SNI', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(mode: SniMode.real, errorKind: TlsErrorKind.connectionReset),
          tls(mode: SniMode.none, success: true),
        ],
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.sniBlocked);
    });

    test('блокировка DNS важнее прочих находок', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [
          DnsAnomaly(
            kind: DnsAnomalyKind.blocked,
            title: 'DNS-блокировка',
            confidence: 0.9,
          ),
        ],
        systemAddresses: const [],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: const [],
        tlsResults: const [],
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.dnsBlocked);
      expect(verdict.summary, contains('DNS'));
    });

    test('страница-заглушка', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(mode: SniMode.real, success: true, subject: 'CN=example.com')
        ],
        httpResult: const HttpResult(
          url: 'https://example.com',
          statusCode: 200,
          blockPageMarker: 'страница «Доступ ограничен»',
        ),
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.blockPage);
    });

    test('перехват TLS: сертификат от государственного УЦ', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(
            mode: SniMode.real,
            success: true,
            issuer: 'Russian Trusted Root CA',
            subject: 'CN=example.com',
          ),
        ],
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.mitm);
      expect(verdict.confidence, greaterThan(0.8));
    });

    test('блокировка по IP: TCP не идёт, а контрольный сайт доступен', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: false, outcome: TcpOutcome.timeout)],
        tlsResults: const [],
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.ipBlocked);
    });

    test('RST после установления соединения', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(mode: SniMode.real, errorKind: TlsErrorKind.connectionReset)
        ],
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.rstInjected);
    });
  });

  group('Честный вердикт, когда данных нет', () {
    test('упавший резолвер и недоступный эталон — не «Блокировка DNS»', () {
      // Сценарий с Android: системный DNS не отвечает, DoH-эталон тоже.
      final verdict = classifier.classify(
        dnsAnomalies: const [
          DnsAnomaly(
            kind: DnsAnomalyKind.serverError,
            title: 'Резолвер Система ответил ошибкой',
            detail: "SocketException: Failed host lookup: 'ya.ru'",
            confidence: 0.4,
          ),
          DnsAnomaly(
            kind: DnsAnomalyKind.referenceUnavailable,
            title: 'Эталонный резолвер недоступен',
            detail: "Failed host lookup: 'cloudflare-dns.com'",
            confidence: 0.3,
          ),
        ],
        systemAddresses: const [],
        referenceAddresses: const [],
        tcpResults: const [],
        tlsResults: const [],
        controlReachable: false,
        controlResolved: false,
        localResolutionFailed: true,
        host: 'ya.ru',
      );

      expect(verdict.kind, isNot(BlockKind.dnsBlocked));
      expect(verdict.kind, BlockKind.inconclusive);
      expect(verdict.summary, contains('DNS'));
    });

    test('резолвер молчит даже на контрольный домен — сломана работа DNS', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const [],
        referenceAddresses: const [],
        tcpResults: const [],
        tlsResults: const [],
        controlResolved: false,
        localResolutionFailed: true,
        host: 'ya.ru',
      );

      expect(verdict.kind, BlockKind.inconclusive);
      expect(
        verdict.findings
            .any((f) => f.title.contains('Локальный DNS не отвечает')),
        isTrue,
      );
      expect(verdict.recommendations, isNotEmpty);
    });

    test('контрольный домен резолвится, а целевой — нет: блокировка DNS', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [
          DnsAnomaly(
            kind: DnsAnomalyKind.localNxDomain,
            title: 'Локальный DNS не находит домен',
            confidence: 0.6,
          ),
        ],
        systemAddresses: const [],
        referenceAddresses: const [],
        tcpResults: const [],
        tlsResults: const [],
        controlResolved: true,
        host: 'ya.ru',
      );

      expect(verdict.kind, BlockKind.dnsBlocked);
      expect(verdict.confidence, greaterThan(0.7));
    });

    test('резолвер упал, но контрольный домен резолвится — блокировка DNS', () {
      // Сценарий с Android: getaddrinfo не отличает NXDOMAIN от сетевой
      // ошибки, но контрольный домен через тот же резолвер находится.
      final verdict = classifier.classify(
        dnsAnomalies: const [
          DnsAnomaly(
            kind: DnsAnomalyKind.serverError,
            title: 'Резолвер Система ответил ошибкой',
            detail: "SocketException: Failed host lookup: 'facebook.com'",
            confidence: 0.4,
          ),
        ],
        systemAddresses: const [],
        referenceAddresses: const ['31.13.72.36'],
        tcpResults: const [],
        tlsResults: const [],
        controlResolved: true,
        localResolutionFailed: true,
        host: 'facebook.com',
      );

      expect(verdict.kind, BlockKind.dnsBlocked);
      expect(verdict.confidence, greaterThan(0.7));
      expect(
        verdict.findings.any((f) => f.title.contains('не отдаёт адрес')),
        isTrue,
      );
    });

    test('сайт открывается, эталон недоступен — вердикт «Доступен»', () {
      final verdict = classifier.classify(
        dnsAnomalies: const [
          DnsAnomaly(
            kind: DnsAnomalyKind.referenceUnavailable,
            title: 'Эталонный резолвер недоступен',
            confidence: 0.3,
          ),
        ],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const [],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(
            mode: SniMode.real,
            success: true,
            issuer: 'Let\'s Encrypt',
            subject: 'CN=example.com',
          ),
        ],
        controlReachable: true,
        host: 'example.com',
      );

      expect(verdict.kind, BlockKind.none);
      expect(verdict.isClean, isTrue);
    });
  });

  group('Советы по обходу блокировки', () {
    Verdict sniVerdict(DpiClassifier classifier) {
      return classifier.classify(
        dnsAnomalies: const [],
        systemAddresses: const ['93.184.216.34'],
        referenceAddresses: const ['93.184.216.34'],
        tcpResults: [tcp(ok: true)],
        tlsResults: [
          tls(mode: SniMode.real, errorKind: TlsErrorKind.connectionReset),
          tls(mode: SniMode.random, success: true),
        ],
        controlReachable: true,
        host: 'example.com',
      );
    }

    test('по умолчанию советы по обходу скрыты', () {
      final verdict = sniVerdict(const DpiClassifier());
      final text = verdict.recommendations.join(' ');

      expect(text, isNot(contains('GoodbyeDPI')));
      expect(text, isNot(contains('zapret')));
      expect(text, isNot(contains('VPN')));
      expect(text, isNot(contains('ECH')));
      expect(verdict.recommendations, isNotEmpty,
          reason: 'диагностические советы остаются');
    });

    test('с includeBypassAdvice обходные советы возвращаются', () {
      const withBypass = DpiClassifier(includeBypassAdvice: true);
      final text = sniVerdict(withBypass).recommendations.join(' ');

      expect(text, contains('GoodbyeDPI'));
      expect(text, contains('VPN'));
    });

    test('при выключенных рекомендациях список пуст', () {
      const silent = DpiClassifier(recommendationsEnabled: false);
      expect(sniVerdict(silent).recommendations, isEmpty);
    });
  });
}
