import 'dart:io';

import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

void main() {
  group('HTTP-проба', () {
    late HttpServer server;

    tearDown(() async {
      await server.close(force: true);
    });

    /// Поднимает сервер с одним обработчиком и отдаёт его адрес.
    Future<String> start(
      Future<void> Function(HttpRequest request) handler,
    ) async {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        try {
          await handler(request);
        } finally {
          await request.response.close();
        }
      });
      return 'http://127.0.0.1:${server.port}';
    }

    test('следует за редиректом и записывает цепочку', () async {
      final base = await start((request) async {
        if (request.uri.path == '/') {
          request.response.statusCode = 302;
          request.response.headers.set('location', '/final');
          return;
        }
        request.response.statusCode = 200;
        request.response.write('готово');
      });

      final result = await probeHttp('$base/');

      expect(result.statusCode, 200);
      expect(result.redirects, ['$base/ → $base/final']);
      expect(result.finalUrl, '$base/final');
      expect(result.bodySnippet, contains('готово'));
    });

    test('редирект на себя не обрывает пробу', () async {
      // Так ведут себя защиты от ботов: сервер отвечает 307 на тот же адрес.
      // Раньше клиент сам шёл по редиректам и падал с «Redirect loop detected».
      final base = await start((request) async {
        request.response.statusCode = 307;
        request.response.headers.set('location', request.uri.toString());
        request.response.write('challenge');
      });

      final result = await probeHttp('$base/');

      expect(result.error, isNull);
      expect(result.statusCode, 307);
      expect(result.redirects, isNotEmpty);
    });

    test('слишком много редиректов — понятная ошибка', () async {
      final base = await start((request) async {
        request.response.statusCode = 302;
        request.response.headers.set('location', '/next');
      });

      final result = await probeHttp('$base/', maxRedirects: 2);

      expect(result.statusCode, isNull);
      expect(result.error, contains('Слишком много редиректов'));
      expect(result.redirects.length, 3);
    });

    test('цикл редиректов A → B → A не зацикливает пробу', () async {
      final base = await start((request) async {
        request.response.statusCode = 302;
        request.response.headers.set(
          'location',
          request.uri.path == '/b' ? '/' : '/b',
        );
      });

      final result = await probeHttp('$base/', maxRedirects: 3);

      expect(result.statusCode, isNull);
      expect(result.error, contains('Слишком много редиректов'));
      expect(result.redirects.first, '$base/ → $base/b');
    });

    test('распознаёт страницу-заглушку', () async {
      final base = await start((request) async {
        request.response.statusCode = 403;
        request.response.write('<html>Доступ ограничен</html>');
      });

      final result = await probeHttp('$base/');

      expect(result.statusCode, 403);
      expect(result.blockPageMarker, isNotNull);
    });
  });
}
