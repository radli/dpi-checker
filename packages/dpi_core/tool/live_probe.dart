/// Живая проверка сбора улик пробами приложения — то, что делает Android.
///
/// ```
/// dart run tool/live_probe.dart matchtv.ru
/// ```
library;

import 'dart:io';

import 'package:dpi_core/dpi_core.dart';

Future<void> main(List<String> args) async {
  final host = args.isEmpty ? 'example.org' : args.first;

  stdout.writeln('Собираем улики пробами приложения по $host');
  stdout.writeln();

  final collector = ProbeEvidenceCollector(
    timeout: const Duration(seconds: 15),
  );

  final bundle = await collector.collect(
    host,
    onProgress: (tool, done) {
      stdout.writeln('[${done ? '✓' : '→'}] ${tool.title}');
    },
  );

  stdout.writeln();
  for (final item in bundle.items) {
    stdout.writeln('--- ${item.label} ---');
    stdout.writeln('${item.task.sourceTitle}: ${item.sourceLine}');
    if (item.outcome.error != null) {
      stdout.writeln('Ошибка: ${item.outcome.error}');
    }
    stdout.writeln(item.outcome.output);
    if (item.note != null) {
      stdout.writeln('Примечание: ${item.note}');
    }
    stdout.writeln();
  }
}
