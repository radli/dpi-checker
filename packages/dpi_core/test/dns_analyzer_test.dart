import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

void main() {
  const analyzer = DnsAnalyzer();

  DnsResponse response({
    required List<String> addresses,
    int ttl = 300,
    int rcode = DnsRcode.noError,
    List<String> cname = const [],
  }) {
    return DnsResponse(
      server: 'test',
      transport: DnsTransport.udp,
      rcode: rcode,
      answers: [
        for (final a in addresses)
          DnsRecord(name: 'example.com', type: DnsType.a, ttl: ttl, address: a),
        for (final c in cname)
          DnsRecord(
              name: 'example.com', type: DnsType.cname, ttl: ttl, target: c),
      ],
      cnameChain: cname,
      questions: const [DnsQuestion(name: 'example.com', type: DnsType.a)],
      ttl: addresses.isEmpty ? null : ttl,
    );
  }

  group('Поиск подмены DNS', () {
    test('заглушка 0.0.0.0 распознаётся', () {
      final comparison = analyzer.analyze(
        responses: {
          'Система': response(addresses: ['0.0.0.0']),
        },
        reference: response(addresses: ['93.184.216.34']),
        systemKey: 'Система',
      );

      expect(
        comparison.anomalies.map((a) => a.kind),
        contains(DnsAnomalyKind.sinkhole),
      );
    });

    test('NXDOMAIN при живом эталоне — блокировка, а не подмена', () {
      final comparison = analyzer.analyze(
        responses: {
          'Система': response(addresses: [], rcode: DnsRcode.nameError),
        },
        reference: response(addresses: ['93.184.216.34']),
        systemKey: 'Система',
      );

      final kinds = comparison.anomalies.map((a) => a.kind).toList();
      expect(kinds, contains(DnsAnomalyKind.blocked));
      expect(kinds, isNot(contains(DnsAnomalyKind.sinkhole)));
    });

    test('TTL-рассинхрон с эталоном', () {
      final comparison = analyzer.analyze(
        responses: {
          'Система': response(addresses: ['93.184.216.34'], ttl: 60),
        },
        reference: response(addresses: ['93.184.216.34'], ttl: 3600),
        systemKey: 'Система',
      );

      expect(
        comparison.anomalies.map((a) => a.kind),
        contains(DnsAnomalyKind.ttlMismatch),
      );
    });

    test('частичная подмена: не хватает части адресов', () {
      final comparison = analyzer.analyze(
        responses: {
          'Система': response(addresses: ['93.184.216.34']),
        },
        reference: response(addresses: ['93.184.216.34', '93.184.216.35']),
        systemKey: 'Система',
      );

      expect(
        comparison.anomalies.map((a) => a.kind),
        contains(DnsAnomalyKind.partialAnswer),
      );
    });

    test('совпадающие ответы не дают ложных срабатываний', () {
      final comparison = analyzer.analyze(
        responses: {
          'Система': response(addresses: ['93.184.216.34', '93.184.216.35']),
        },
        reference: response(addresses: ['93.184.216.34', '93.184.216.35']),
        systemKey: 'Система',
      );

      expect(comparison.anomalies, isEmpty);
    });

    test('приватные адреса считаются заглушками', () {
      expect(analyzer.isSinkhole('192.168.1.1'), isTrue);
      expect(analyzer.isSinkhole('10.0.0.1'), isTrue);
      expect(analyzer.isSinkhole('172.16.0.1'), isTrue);
      expect(analyzer.isSinkhole('127.0.0.1'), isTrue);
      expect(analyzer.isSinkhole('93.184.216.34'), isFalse);
      expect(analyzer.isSinkhole('8.8.8.8'), isFalse);
    });
  });
}
