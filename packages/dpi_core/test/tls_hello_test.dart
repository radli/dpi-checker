import 'dart:io';
import 'dart:typed_data';

import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

/// Разбирает ClientHello и достаёт SNI (расширение 0x0000).
///
/// Тестовый сервер должен видеть, какое имя ушло в ClientHello, — иначе
/// нельзя проверить, что проба «без SNI» действительно отправляет пустое
/// расширение server_name.
String? readSni(Uint8List hello) {
  // Запись TLS: тип (1) + версия (2) + длина (2), затем заголовок handshake.
  var o = 5;

  int u8() => hello[o++];
  int u16() {
    final v = (hello[o] << 8) | hello[o + 1];
    o += 2;
    return v;
  }

  o += 4; // handshake: тип (1) + длина (3)
  o += 2; // legacy_version
  o += 32; // random

  final sessionIdLen = u8();
  o += sessionIdLen;
  final cipherSuitesLen = u16();
  o += cipherSuitesLen;
  final compressionLen = u8();
  o += compressionLen;

  final extTotal = u16();
  final end = o + extTotal;
  while (o + 4 <= end) {
    final extType = u16();
    final extLen = u16();
    final extEnd = o + extLen;
    if (extType == 0x0000) {
      u16(); // server_name_list length
      u8(); // name_type
      final nameLen = u16();
      return String.fromCharCodes(hello.sublist(o, o + nameLen));
    }
    o = extEnd;
  }
  return null;
}

/// Поднимает сервер, который читает ClientHello и отвечает заранее заданными
/// байтами.
Future<ServerSocket> startFakeServer(
  List<int> reply, {
  void Function(String? sni)? onHello,
}) async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((socket) {
    socket.listen(
      (data) {
        onHello?.call(readSni(data));
        if (reply.isNotEmpty) socket.add(reply);
      },
      onDone: socket.close,
      onError: (_) => socket.destroy(),
    );
  });
  return server;
}

/// Запись TLS с ServerHello внутри.
List<int> serverHelloRecord() => [
      0x16, 0x03, 0x03, 0x00, 0x2a, // record: handshake
      0x02, 0x00, 0x00, 0x26, // handshake: ServerHello
      0x03, 0x03, // version
      ...List<int>.filled(32, 0), // random
      0x00, // session_id
      0x13, 0x01, // cipher_suite
      0x00, // compression
      0x00, 0x00, // extensions
    ];

/// Запись TLS с alert'ом.
List<int> alertRecord(int code) => [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code];

void main() {
  group('ClientHello без SNI', () {
    test('в ClientHello нет расширения server_name', () {
      final hello = buildClientHello();
      // Ищем байты типа записи 0x16 — начало ClientHello.
      expect(hello[0], 0x16);
      expect(readSni(hello), isNull);
    });

    test('с заданным именем server_name присутствует', () {
      final hello = buildClientHello(sni: 'example.com');
      expect(readSni(hello), 'example.com');
    });

    test('сервер получает ClientHello без SNI', () async {
      String? seen;
      final server = await startFakeServer(
        serverHelloRecord(),
        onHello: (sni) => seen = sni,
      );

      final result = await probeWithoutSni(
        '127.0.0.1',
        server.port,
        timeout: const Duration(seconds: 3),
      );

      expect(seen, isNull, reason: 'SNI не должен отправляться');
      expect(result.answer, TlsHelloAnswer.serverHello);
      expect(result.serverResponded, isTrue);
      await server.close();
    });

    test('сервер получает SNI, когда имя задано явно', () async {
      String? seen;
      final server = await startFakeServer(
        serverHelloRecord(),
        onHello: (sni) => seen = sni,
      );

      await probeWithSni(
        '127.0.0.1',
        server.port,
        'example.com',
        timeout: const Duration(seconds: 3),
      );

      expect(seen, 'example.com');
      await server.close();
    });
  });

  group('Ответ сервера', () {
    test('ServerHello — сервер ответил', () async {
      final server = await startFakeServer(serverHelloRecord());

      final result = await probeWithoutSni(
        '127.0.0.1',
        server.port,
        timeout: const Duration(seconds: 3),
      );

      expect(result.answer, TlsHelloAnswer.serverHello);
      expect(result.serverResponded, isTrue);
      expect(result.isDropped, isFalse);
      await server.close();
    });

    test('alert — сервер ответил, значит путь открыт', () async {
      final server =
          await startFakeServer(alertRecord(112)); // unrecognized_name

      final result = await probeWithoutSni(
        '127.0.0.1',
        server.port,
        timeout: const Duration(seconds: 3),
      );

      expect(result.answer, TlsHelloAnswer.alert);
      expect(result.alertCode, 112);
      expect(result.alertDescription, 'unrecognized_name');
      expect(result.serverResponded, isTrue);
      await server.close();
    });

    test('тишина в ответ — это обрыв, а не ответ сервера', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((socket) {
        // Молчим: принимаем соединение, но ничего не отвечаем.
        socket.listen((_) {});
      });

      final result = await probeWithoutSni(
        '127.0.0.1',
        server.port,
        timeout: const Duration(milliseconds: 600),
      );

      expect(result.answer, TlsHelloAnswer.timeout);
      expect(result.serverResponded, isFalse);
      expect(result.isDropped, isTrue);
      await server.close();
    });
  });

  group('Проба без SNI в общей проверке', () {
    test('SniMode.none означает, что имя в ClientHello отсутствует', () async {
      String? seen;
      final server = await startFakeServer(
        serverHelloRecord(),
        onHello: (sni) => seen = sni,
      );

      final result = await probeTls(
        '127.0.0.1',
        server.port,
        host: 'example.com',
        sniMode: SniMode.none,
        timeout: const Duration(seconds: 3),
      );

      expect(seen, isNull);
      expect(result.sniMode, SniMode.none);
      expect(result.serverName, isNull);
      expect(result.success, isTrue);
      await server.close();
    });

    test('таймаут без ответа сервера — проба неуспешна', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((socket) {
        socket.listen((_) {});
      });

      final result = await probeTls(
        '127.0.0.1',
        server.port,
        host: 'example.com',
        sniMode: SniMode.none,
        timeout: const Duration(milliseconds: 600),
      );

      expect(result.success, isFalse);
      expect(result.error, isNotNull);
      await server.close();
    });
  });
}
