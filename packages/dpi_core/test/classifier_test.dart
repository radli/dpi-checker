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
}
