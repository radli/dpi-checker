/// Живая проверка модуля доказательств: собираем улики по хосту.
///
/// ```
/// dart run tool/live_evidence.dart example.org
/// ```
library;

import 'dart:io';

import 'package:dpi_core/dpi_core.dart';

Future<void> main(List<String> args) async {
  final host = args.isEmpty ? 'example.org' : args.first;

  stdout.writeln('Собираем улики по $host '
      '(платформа: ${HostPlatform.detect().name})');
  stdout.writeln();

  final collector = EvidenceCollector(
    platform: HostPlatform.detect(),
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
    stdout.writeln('--- ${item.command.label} ---');
    stdout.writeln('Команда: ${item.command.commandLine}');
    if (item.outcome.error != null) {
      stdout.writeln('Ошибка: ${item.outcome.error}');
    }
    if (item.outcome.output.isNotEmpty) {
      stdout.writeln(item.outcome.output);
    }
    if (item.command.note != null) {
      stdout.writeln('Примечание: ${item.command.note}');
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
