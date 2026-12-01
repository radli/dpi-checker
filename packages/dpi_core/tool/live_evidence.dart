/// Живая проверка модуля доказательств: собираем улики по хосту.
///
/// ```
/// dart run tool/live_evidence.dart example.org
/// dart run tool/live_evidence.dart example.org --android
/// ```
///
/// Флаг `--android` заставляет собрать улики так, как это делает телефон:
/// системных утилит нет, замеры снимают пробы самого приложения. Так можно
/// проверить андроидный путь на обычном компьютере.
library;

import 'dart:io';

import 'package:dpi_core/dpi_core.dart';

Future<void> main(List<String> args) async {
  final flags = args.where((a) => a.startsWith('--')).toList();
  final hosts = args.where((a) => !a.startsWith('--')).toList();
  final host = hosts.isEmpty ? 'example.org' : hosts.first;

  final platform = flags.contains('--android')
      ? HostPlatform.android
      : HostPlatform.detect();

  stdout.writeln('Собираем улики по $host (платформа: ${platform.name})');
  stdout.writeln();

  final collector = EvidenceCollector(
    platform: platform,
    commandTimeout: const Duration(seconds: 20),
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
    if (item.outcome.output.isNotEmpty) {
      stdout.writeln(item.outcome.output);
    }
    if (item.note != null) {
      stdout.writeln('Примечание: ${item.note}');
    }
    stdout.writeln();
  }

  stdout.writeln('Текст обращения (ЦМУ ССОП):');
  stdout.writeln('----------------------------------------');
  final complaint = const ComplaintBuilder().build(
    result: SiteCheckResult(
      url: 'https://$host/',
      host: host,
      checkedAt: DateTime.now(),
    ),
    target: ComplaintTarget.cmuSsoP,
    evidence: bundle,
  );
  stdout.writeln(complaint);
}
