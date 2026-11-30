/// Живая проверка ядра: запускает полный конвейер и печатает отчёт.
///
/// Запуск:
/// ```
/// dart run tool/live_check.dart ya.ru
/// ```
library;

import 'dart:io';

import 'package:dpi_core/dpi_core.dart';

Future<void> main(List<String> args) async {
  final target = args.isEmpty ? 'ya.ru' : args.first;
  final checker = SiteChecker();

  final result = await checker.check(target);

  stdout.writeln('DPI Checker — ${result.url}');
  stdout.writeln('Проверено: ${result.checkedAt.toIso8601String()}');
  stdout.writeln();

  final verdict = result.verdict;
  if (verdict != null) {
    stdout.writeln(
      'ДИАГНОЗ: ${verdict.kind.title} (уверенность ${(verdict.confidence * 100).round()}%)',
    );
    stdout.writeln(verdict.summary);
    stdout.writeln();
    for (final f in verdict.findings) {
      stdout.writeln('- ${f.title}');
      if (f.detail != null) stdout.writeln('  ${f.detail}');
      for (final e in f.evidence) {
        stdout.writeln('  · $e');
      }
    }
    stdout.writeln();
  }

  stdout.writeln('ЭТАПЫ:');
  for (final stage in result.stages) {
    final time = stage.duration?.inMilliseconds;
    stdout.writeln(
      '- ${stage.stage.label}: ${stage.ok ? 'OK' : 'СБОЙ'}'
      '${time != null ? ' ($time ms)' : ''}'
      '${stage.detail != null ? ' — ${stage.detail}' : ''}',
    );
  }

  stdout.writeln();
  stdout.writeln('DNS:');
  final comparison = result.dnsComparison;
  if (comparison != null) {
    for (final e in comparison.responses.entries) {
      final addresses = e.value.uniqueAddresses;
      stdout.writeln(
        '- ${e.key}: '
        '${addresses.isEmpty ? (e.value.error ?? 'нет адресов') : addresses.join(', ')}'
        '${e.value.ttl != null ? ' TTL ${e.value.ttl}' : ''}',
      );
    }
  }

  stdout.writeln();
  stdout.writeln('Контрольный домен резолвится: ${result.controlResolved}');
  stdout.writeln('Контрольный сайт доступен: ${result.controlReachable}');
}
