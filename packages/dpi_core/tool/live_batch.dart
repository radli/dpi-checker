/// Живая пакетная проверка: прогон по списку доменов с сводкой.
///
/// ```
/// dart run tool/live_batch.dart ya.ru facebook.com vk.com
/// ```
library;

import 'dart:io';

import 'package:dpi_core/dpi_core.dart';

Future<void> main(List<String> args) async {
  final hosts = args.isEmpty ? ['ya.ru', 'vk.com', 'facebook.com'] : args;

  final batch = BatchChecker(
    checker: SiteChecker(),
    concurrency: 4,
    attempts: 1,
  );

  final result = await batch.run(
    hosts,
    control: const ['example.com'],
    onProgress: (done, total, host) {
      stdout.writeln('[$done/$total] $host');
    },
  );

  stdout.writeln();
  stdout.writeln(describeBatch(result));

  stdout.writeln();
  stdout.writeln('Подробно по каждому хосту:');
  for (final item in [...result.control, ...result.items]) {
    stdout.writeln('- ${item.host} — ${item.shortVerdict}');
    final findings = item.verdict?.findings ?? const <Finding>[];
    for (final finding in findings) {
      stdout.writeln('    · ${finding.title}');
      for (final evidence in finding.evidence) {
        stdout.writeln('      $evidence');
      }
    }
  }
}
