import 'dart:typed_data';

import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

void main() {
  group('DNS-пакеты', () {
    test('запрос собирается по RFC 1035', () {
      final bytes = encodeDnsQuery('example.com', DnsType.a, 0x1234);

      expect(bytes[0], 0x12);
      expect(bytes[1], 0x34);
      expect(bytes[2] & 0x80, 0, reason: 'QR должен быть 0 в запросе');
      expect(bytes[2] & 0x01, 0x01, reason: 'RD установлен');
      expect(bytes[4], 0x00);
      expect(bytes[5], 0x01, reason: 'QDCOUNT = 1');

      // 12 байт заголовка, затем 1+7 «example», 1+3 «com», 0, тип, класс.
      expect(bytes[12], 7);
      expect(String.fromCharCodes(bytes.sublist(13, 20)), 'example');
      expect(bytes[20], 3);
      expect(String.fromCharCodes(bytes.sublist(21, 24)), 'com');
      expect(bytes[24], 0, reason: 'терминатор имени');
      expect((bytes[25] << 8) | bytes[26], DnsType.a);
      expect((bytes[27] << 8) | bytes[28], 1, reason: 'CLASS IN');
    });

    test('ответ разбирается: A-записи, TTL, CNAME-цепочка', () {
      final bytes = buildResponse();

      final message = decodeDnsMessage(bytes);

      expect(message.isResponse, isTrue);
      expect(message.rcode, DnsRcode.noError);
      expect(message.questions.single.name, 'example.com');
      expect(message.answers.length, 2);

      final a = message.answers.first;
      expect(a.type, DnsType.a);
      expect(a.address, '93.184.216.34');
      expect(a.ttl, 300);

      expect(message.answers[1].isCname, isTrue);
      expect(message.answers[1].target, 'cdn.example.net');
      expect(extractCnameChain(message), ['cdn.example.net']);
      expect(minimumTtl(message), 300);
    });

    test('битый пакет вызывает FormatException', () {
      expect(
        () => decodeDnsMessage(Uint8List.fromList([1, 2, 3])),
        throwsA(isA<FormatException>()),
      );
    });
  });
}

/// Собирает тестовый ответ вручную (сжатие имён в ответе не используем).
Uint8List buildResponse() {
  final bytes = <int>[
    0x12, 0x34, // id
    0x81, 0x80, // QR + RD + RA
    0x00, 0x01, // QDCOUNT
    0x00, 0x02, // ANCOUNT
    0x00, 0x00, // NSCOUNT
    0x00, 0x00, // ARCOUNT
    // вопрос: example.com A IN
    7, ...'example'.codeUnits, 3, ...'com'.codeUnits, 0,
    0x00, 0x01, 0x00, 0x01,
    // ответ 1: A 93.184.216.34 TTL 300
    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
    0x00, 0x00, 0x01, 0x2C, // TTL 300
    0x00, 0x04, 93, 184, 216, 34,
    // ответ 2: CNAME cdn.example.net TTL 300
    0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01,
    0x00, 0x00, 0x01, 0x2C,
    0x00, 0x11, 3, ...'cdn'.codeUnits, 7, ...'example'.codeUnits, 3,
    ...'net'.codeUnits, 0,
  ];
  return Uint8List.fromList(bytes);
}
