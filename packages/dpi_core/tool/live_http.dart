/// Проверка HTTP-пробы на сайтах с редиректами.
///
/// ```
/// dart run tool/live_http.dart <адрес> [...]
/// ```
library;

import 'dart:io';

import 'package:dpi_core/dpi_core.dart';

Future<void> main(List<String> args) async {
  final urls = args.isEmpty
      ? [
          'https://matchtv.ru/',
          'http://example.com/',
          'https://www.google.com/'
        ]
      : args;

  for (final url in urls) {
    final result = await probeHttp(url, timeout: const Duration(seconds: 12));
    stdout.writeln('--- $url ---');
    stdout.writeln('код: ${result.statusCode}');
    stdout.writeln('итоговый URL: ${result.finalUrl}');
    stdout.writeln('редиректы: ${result.redirects}');
    stdout.writeln('заглушка: ${result.blockPageMarker}');
    if (result.error != null) stdout.writeln('ошибка: ${result.error}');
    stdout.writeln();
  }
}
