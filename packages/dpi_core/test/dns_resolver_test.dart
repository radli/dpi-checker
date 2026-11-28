import 'dart:typed_data';

import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

import 'helpers/mock_dns.dart';

void main() {
  group('DNS-клиент', () {
    final open = <MockDnsServer>[];

    tearDown(() {
      for (final s in open) {
        s.close();
      }
      open.clear();
    });

    test('разбирает ответ UDP-резолвера', () async {
      final server = await MockDnsServer.start(
        udpHandler: (id, qname, qtype) => buildDnsResponse(
          id: id,
          qname: qname,
          qtype: qtype,
          answers: const [
            MockAnswer(type: DnsType.a, data: '93.184.216.34', ttl: 300),
            MockAnswer(type: DnsType.a, data: '93.184.216.35', ttl: 300),
          ],
        ),
      );
      open.add(server);

      final response = await queryDnsServer(
        DnsServer(host: '127.0.0.1', port: server.port),
        'example.com',
      );

      expect(response.isSuccess, isTrue);
      expect(response.transport, DnsTransport.udp);
      expect(response.uniqueAddresses, ['93.184.216.34', '93.184.216.35']);
      expect(response.ttl, 300);
      expect(response.latency, isNotNull);
    });

    test('при флаге TC повторяет запрос по TCP', () async {
      final server = await MockDnsServer.start(
        // По UDP отвечаем «обрезано» — клиент обязан перейти на TCP.
        udpHandler: (id, qname, qtype) => buildDnsResponse(
          id: id,
          qname: qname,
          qtype: qtype,
          truncated: true,
        ),
        tcpHandler: (id, qname, qtype) => buildDnsResponse(
          id: id,
          qname: qname,
          qtype: qtype,
          answers: const [
            MockAnswer(type: DnsType.a, data: '1.2.3.4', ttl: 60),
          ],
        ),
      );
      open.add(server);

      final response = await queryDnsServer(
        DnsServer(host: '127.0.0.1', port: server.port),
        'example.com',
      );

      expect(response.transport, DnsTransport.tcp);
      expect(response.uniqueAddresses, ['1.2.3.4']);
    });

    test('NXDOMAIN распознаётся', () async {
      final server = await MockDnsServer.start(
        udpHandler: (id, qname, qtype) => buildDnsResponse(
          id: id,
          qname: qname,
          qtype: qtype,
          rcode: DnsRcode.nameError,
        ),
      );
      open.add(server);

      final response = await queryDnsServer(
        DnsServer(host: '127.0.0.1', port: server.port),
        'blocked.example',
      );

      expect(response.isNxDomain, isTrue);
      expect(response.isSuccess, isFalse);
      expect(response.addresses, isEmpty);
    });

    test('таймаут не висит бесконечно', () async {
      final server = await MockDnsServer.start(
        udpHandler: (id, qname, qtype) => Uint8List(0), // молчащий сервер
      );
      open.add(server);

      expect(
        () => queryDnsServer(
          DnsServer(host: '127.0.0.1', port: server.port),
          'example.com',
          timeout: const Duration(milliseconds: 300),
        ),
        throwsA(
          isA<DnsProbeException>().having((e) => e.timeout, 'timeout', isTrue),
        ),
      );
    });
  });
}
