/// Сбор улик по хосту и экспорт отчётов.
library;

import 'dart:convert';
import 'dart:io';

import '../model/net_models.dart';
import 'command_runner.dart';
import 'complaint_builder.dart';
import 'evidence_models.dart';
import 'probe_collector.dart';

/// Собирает улики: выполняет команды и складывает фактический вывод.
class EvidenceCollector {
  const EvidenceCollector({
    this.platform = HostPlatform.windows,
    this.runner = const CommandRunner(),
    this.commandTimeout = const Duration(seconds: 15),
  });

  /// Под какую ОС строим команды.
  final HostPlatform platform;

  /// Исполнитель команд.
  final CommandRunner runner;

  /// Таймаут одной команды.
  final Duration commandTimeout;

  /// Есть ли в системе утилиты, которыми можно снять улики.
  ///
  /// На Android системных программ нет: `ping`, `traceroute`, `nslookup`,
  /// `openssl` и `curl` в системе отсутствуют, и запустить их неоткуда.
  /// Там улики снимает само приложение — см. [ProbeEvidenceCollector].
  bool get hasSystemUtilities =>
      EvidenceCommandBuilder.hasSystemUtilities(platform);

  /// Выполняет действия для [host] и возвращает собранные улики.
  ///
  /// Действия идут по очереди: это и медленнее, но честнее — одновременные
  /// пинги и трассировки забивают канал и мешают увидеть картину.
  Future<EvidenceBundle> collect(
    String host, {
    String? referenceAddress,
    DateTime? collectedAt,
    void Function(EvidenceTool tool, bool done)? onProgress,
  }) async {
    final probes = ProbeEvidenceCollector(timeout: commandTimeout);

    if (!hasSystemUtilities) {
      return probes.collect(
        host,
        referenceAddress: referenceAddress,
        collectedAt: collectedAt,
        onProgress: onProgress,
      );
    }

    final builder = EvidenceCommandBuilder(
      platform: platform,
      commandTimeout: commandTimeout,
    );
    final commands = builder.forHost(host, referenceAddress: referenceAddress);

    final items = <EvidenceItem>[];
    for (final group in _byTool(commands).entries) {
      onProgress?.call(group.key, false);

      final outcomes = <CommandOutcome>[];
      for (final command in group.value) {
        outcomes.add(await runner.run(command, timeout: commandTimeout));
      }

      // Утилиты в системе может не оказаться: на минимальном Linux нет ни
      // `dig`, ни `traceroute`. Тогда снимаем тот же замер собственными
      // пробами приложения — улика получается настоящая, а не отказ.
      final allMissing = outcomes.every((o) => o.missingProgram);
      if (allMissing) {
        final replacements = await probes.collectTool(
          group.key,
          host,
          referenceAddress: referenceAddress,
        );
        if (replacements.isNotEmpty) {
          items.addAll(replacements);
        } else {
          items.addAll([
            for (var i = 0; i < group.value.length; i++)
              EvidenceItem(task: group.value[i], outcome: outcomes[i]),
          ]);
        }
      } else {
        items.addAll([
          for (var i = 0; i < group.value.length; i++)
            EvidenceItem(task: group.value[i], outcome: outcomes[i]),
        ]);
      }

      onProgress?.call(group.key, true);
    }

    return EvidenceBundle(
      host: host,
      collectedAt: collectedAt ?? DateTime.now(),
      items: items,
    );
  }

  /// Группирует команды по инструменту, сохраняя порядок первого появления.
  Map<EvidenceTool, List<DiagnosticCommand>> _byTool(
    List<DiagnosticCommand> commands,
  ) {
    final groups = <EvidenceTool, List<DiagnosticCommand>>{};
    for (final command in commands) {
      groups.putIfAbsent(command.tool, () => []).add(command);
    }
    return groups;
  }
}

/// Формат выгрузки отчёта.
enum ReportFormat {
  /// Обычный текст — для вставки в письмо.
  text('txt', 'Текст (.txt)'),

  /// Markdown — для читаемого документа.
  markdown('md', 'Markdown (.md)'),

  /// JSON — для машинной обработки, полный набор данных.
  json('json', 'JSON (.json)');

  const ReportFormat(this.extension, this.title);

  /// Расширение файла без точки.
  final String extension;

  /// Название формата в интерфейсе.
  final String title;
}

/// Собирает отчёты для выгрузки.
class ReportExporter {
  const ReportExporter();

  /// Текстовый отчёт: диагноз, этапы, DNS, улики.
  String toText(
    SiteCheckResult result, {
    EvidenceBundle? evidence,
    IpInfo? ipInfo,
    List<UnavailableHost> unavailableHosts = const [],
  }) {
    final buffer = StringBuffer()
      ..writeln('DPI Checker — отчёт о проверке')
      ..writeln('Ресурс: ${result.url}')
      ..writeln('Проверено: ${result.checkedAt.toIso8601String()}')
      ..writeln();

    final verdict = result.verdict;
    if (verdict != null) {
      buffer
        ..writeln('ДИАГНОЗ: ${verdict.kind.title} '
            '(уверенность ${(verdict.confidence * 100).round()}%)')
        ..writeln(verdict.summary)
        ..writeln();
      for (final finding in verdict.findings) {
        buffer.writeln('- ${finding.title}');
        if (finding.detail != null) buffer.writeln('  ${finding.detail}');
        for (final e in finding.evidence) {
          buffer.writeln('  · $e');
        }
      }
      buffer.writeln();
    }

    _writeUnavailableHosts(buffer, unavailableHosts);

    buffer.writeln('ЭТАПЫ:');
    for (final stage in result.stages) {
      final status = stage.ok ? 'OK' : 'СБОЙ';
      final time = stage.duration?.inMilliseconds;
      buffer.writeln(
        '- ${stage.stage.label}: $status'
        '${time != null ? ' ($time ms)' : ''}'
        '${stage.detail != null ? ' — ${stage.detail}' : ''}',
      );
    }

    // Адреса DNS — ключевое доказательство, поэтому печатаем их всегда, даже
    // если сравнение резолверов не выполнялось.
    final comparison = result.dnsComparison;
    final hasDnsSection = comparison != null ||
        result.systemAddresses.isNotEmpty ||
        result.referenceAddresses.isNotEmpty;
    if (hasDnsSection) {
      buffer
        ..writeln()
        ..writeln('DNS:');
      if (result.systemAddresses.isNotEmpty) {
        buffer.writeln(
          '- Системный резолвер: ${result.systemAddresses.join(', ')}',
        );
      }
      if (result.referenceAddresses.isNotEmpty) {
        buffer.writeln(
          '- Эталонный резолвер: ${result.referenceAddresses.join(', ')}',
        );
      }
      if (comparison != null) {
        for (final e in comparison.responses.entries) {
          final addresses = e.value.uniqueAddresses;
          buffer.writeln(
            '- ${e.key}: '
            '${addresses.isEmpty ? 'нет адресов' : addresses.join(', ')}'
            '${e.value.ttl != null ? ' TTL ${e.value.ttl}' : ''}',
          );
        }
      }
    }

    if (ipInfo != null && ipInfo.isOk) {
      buffer
        ..writeln()
        ..writeln('ПОДКЛЮЧЕНИЕ:')
        ..writeln('- Внешний IP: ${ipInfo.ip}')
        ..writeln('- Оператор: ${ipInfo.operator ?? '—'}')
        ..writeln('- ASN: ${ipInfo.asn ?? '—'}');
    }

    _writeEvidence(buffer, evidence);

    buffer
      ..writeln()
      ..writeln(
        'Отчёт подготовлен приложением DPI Checker. Данные не передавались '
        'на сторонние серверы, кроме публичных DNS-резолверов, '
        'использовавшихся как эталон.',
      );

    return buffer.toString();
  }

  /// Markdown-отчёт.
  String toMarkdown(
    SiteCheckResult result, {
    EvidenceBundle? evidence,
    IpInfo? ipInfo,
    List<UnavailableHost> unavailableHosts = const [],
  }) {
    final buffer = StringBuffer()
      ..writeln('# Отчёт о проверке — ${result.host}')
      ..writeln()
      ..writeln('- **Ресурс:** ${result.url}')
      ..writeln('- **Проверено:** ${result.checkedAt.toIso8601String()}');

    final verdict = result.verdict;
    if (verdict != null) {
      buffer
        ..writeln('- **Диагноз:** ${verdict.kind.title} '
            '(уверенность ${(verdict.confidence * 100).round()}%)')
        ..writeln()
        ..writeln('> ${verdict.summary}')
        ..writeln();
      if (verdict.findings.isNotEmpty) {
        buffer.writeln('## Находки');
        buffer.writeln();
        for (final finding in verdict.findings) {
          buffer.writeln('### ${finding.title}');
          if (finding.detail != null) {
            buffer
              ..writeln()
              ..writeln(finding.detail!)
              ..writeln();
          }
          for (final e in finding.evidence) {
            buffer.writeln('- $e');
          }
          buffer.writeln();
        }
      }
    }

    _writeUnavailableHosts(buffer, unavailableHosts, markdown: true);

    buffer
      ..writeln('## Этапы')
      ..writeln()
      ..writeln('| Этап | Результат | Время | Детали |')
      ..writeln('|---|---|---|---|');
    for (final stage in result.stages) {
      final status = stage.ok ? 'OK' : 'СБОЙ';
      final time = stage.duration?.inMilliseconds;
      buffer.writeln(
        '| ${stage.stage.label} | $status | '
        '${time != null ? '$time мс' : '—'} | '
        '${stage.detail ?? stage.error ?? '—'} |',
      );
    }

    final comparison = result.dnsComparison;
    final hasDnsSection = comparison != null ||
        result.systemAddresses.isNotEmpty ||
        result.referenceAddresses.isNotEmpty;
    if (hasDnsSection) {
      buffer
        ..writeln()
        ..writeln('## DNS')
        ..writeln();

      if (result.systemAddresses.isNotEmpty ||
          result.referenceAddresses.isNotEmpty) {
        buffer
          ..writeln('- Системный резолвер: '
              '${result.systemAddresses.isEmpty ? '—' : result.systemAddresses.join(', ')}')
          ..writeln('- Эталонный резолвер: '
              '${result.referenceAddresses.isEmpty ? '—' : result.referenceAddresses.join(', ')}')
          ..writeln();
      }

      if (comparison != null) {
        buffer
          ..writeln('| Резолвер | Адреса | TTL |')
          ..writeln('|---|---|---|');
        for (final e in comparison.responses.entries) {
          final addresses = e.value.uniqueAddresses;
          buffer.writeln(
            '| ${e.key} | '
            '${addresses.isEmpty ? '—' : addresses.join(', ')} | '
            '${e.value.ttl ?? '—'} |',
          );
        }
      }
    }

    if (ipInfo != null && ipInfo.isOk) {
      buffer
        ..writeln()
        ..writeln('## Подключение')
        ..writeln()
        ..writeln('- Внешний IP: ${ipInfo.ip}')
        ..writeln('- Оператор: ${ipInfo.operator ?? '—'}')
        ..writeln('- ASN: ${ipInfo.asn ?? '—'}');
    }

    _writeEvidence(buffer, evidence, markdown: true);

    return buffer.toString();
  }

  /// JSON-отчёт — полный набор технических данных.
  String toJson(
    SiteCheckResult result, {
    EvidenceBundle? evidence,
    IpInfo? ipInfo,
    List<UnavailableHost> unavailableHosts = const [],
  }) {
    final verdict = result.verdict;
    final payload = <String, dynamic>{
      'tool': 'DPI Checker',
      'version': '0.1.0',
      'checkedAt': result.checkedAt.toIso8601String(),
      'url': result.url,
      'host': result.host,
      'verdict': verdict == null
          ? null
          : {
              'kind': verdict.kind.code,
              'title': verdict.kind.title,
              'confidence': verdict.confidence,
              'summary': verdict.summary,
              'findings': [
                for (final f in verdict.findings)
                  {
                    'kind': f.kind.code,
                    'title': f.title,
                    'detail': f.detail,
                    'evidence': f.evidence,
                    'confidence': f.confidence,
                    'severity': f.severity.name,
                  }
              ],
              'recommendations': verdict.recommendations,
            },
      'stages': [
        for (final s in result.stages)
          {
            'stage': s.stage.label,
            'ok': s.ok,
            'durationMs': s.duration?.inMilliseconds,
            'detail': s.detail,
            'error': s.error,
          }
      ],
      'dns': {
        'systemAddresses': result.systemAddresses,
        'referenceAddresses': result.referenceAddresses,
        if (result.dnsComparison != null)
          'responses': {
            for (final e in result.dnsComparison!.responses.entries)
              e.key: {
                'addresses': e.value.uniqueAddresses,
                'ttl': e.value.ttl,
                'rcode': e.value.rcode,
                'nxDomain': e.value.isNxDomain,
              },
          },
      },
      'tls': [
        for (final t in result.tlsResults)
          {
            'host': t.host,
            'sniMode': t.sniMode.name,
            'success': t.success,
            'serverName': t.serverName,
            'subject': t.subject,
            'issuer': t.issuer,
            'sanNames': t.sanNames,
            'error': t.error,
            'errorKind': t.errorKind?.name,
          }
      ],
      'http': result.httpResult == null
          ? null
          : {
              'url': result.httpResult!.url,
              'statusCode': result.httpResult!.statusCode,
              'finalUrl': result.httpResult!.finalUrl,
              'redirects': result.httpResult!.redirects,
              'error': result.httpResult!.error,
              'blockPageMarker': result.httpResult!.blockPageMarker,
            },
      'control': {
        'reachable': result.controlReachable,
        'resolved': result.controlResolved,
      },
      'unavailableHosts': [
        for (final h in unavailableHosts) {'host': h.host, 'reason': h.reason},
      ],
      if (ipInfo != null)
        'ipInfo': {
          'ip': ipInfo.ip,
          'operator': ipInfo.operator,
          'asn': ipInfo.asn,
          'country': ipInfo.country,
          'city': ipInfo.city,
          'source': ipInfo.source,
        },
      if (evidence != null)
        'evidence': {
          'collectedAt': evidence.collectedAt.toIso8601String(),
          'items': [
            for (final item in evidence.items)
              {
                'tool': item.tool.id,
                'label': item.label,
                'command': item.sourceLine,
                'source': item.outcome.source.name,
                'exitCode': item.outcome.exitCode,
                'output': item.outcome.output,
                'error': item.outcome.error,
              }
          ],
        },
    };

    return const JsonEncoder.withIndent('  ').convert(payload);
  }

  /// Отчёт в нужном формате.
  String build(
    ReportFormat format,
    SiteCheckResult result, {
    EvidenceBundle? evidence,
    IpInfo? ipInfo,
    List<UnavailableHost> unavailableHosts = const [],
  }) {
    return switch (format) {
      ReportFormat.text => toText(
          result,
          evidence: evidence,
          ipInfo: ipInfo,
          unavailableHosts: unavailableHosts,
        ),
      ReportFormat.markdown => toMarkdown(
          result,
          evidence: evidence,
          ipInfo: ipInfo,
          unavailableHosts: unavailableHosts,
        ),
      ReportFormat.json => toJson(
          result,
          evidence: evidence,
          ipInfo: ipInfo,
          unavailableHosts: unavailableHosts,
        ),
    };
  }

  /// Имя файла отчёта.
  String fileName(ReportFormat format, String host) {
    final safe = host.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
    final stamp =
        DateTime.now().toIso8601String().replaceAll(':', '-').split('.').first;
    return 'dpi-checker-$safe-$stamp.${format.extension}';
  }

  /// Перечисляет домены, которые не открылись при проверке списка.
  ///
  /// Отчёт снимается по одному домену, но приложение проверяет список: в
  /// отчёте должны быть видны и остальные проблемные домены.
  void _writeUnavailableHosts(
    StringBuffer buffer,
    List<UnavailableHost> unavailableHosts, {
    bool markdown = false,
  }) {
    if (unavailableHosts.isEmpty) return;

    buffer
      ..writeln()
      ..writeln(markdown ? '## Недоступные ресурсы' : 'НЕДОСТУПНЫЕ РЕСУРСЫ:');
    for (final h in unavailableHosts) {
      buffer.writeln(markdown
          ? '- **${h.host}** — ${h.reason}'
          : '- ${h.host} — ${h.reason}');
    }
    buffer.writeln();
  }

  void _writeEvidence(
    StringBuffer buffer,
    EvidenceBundle? evidence, {
    bool markdown = false,
  }) {
    if (evidence == null || evidence.items.isEmpty) return;

    final usable = evidence.items.where((i) => i.outcome.isUsable).toList();
    if (usable.isEmpty) return;

    buffer
      ..writeln()
      ..writeln(markdown ? '## Приложения' : 'ПРИЛОЖЕНИЯ:');

    for (final item in usable) {
      buffer
        ..writeln()
        ..writeln(markdown
            ? '### ${item.tool.title} — ${item.label}'
            : '--- ${item.tool.title}: ${item.label} ---')
        ..writeln('${item.task.sourceTitle}: ${item.sourceLine}')
        ..writeln()
        ..writeln(markdown ? '```' : '')
        ..writeln(item.outcome.output)
        ..writeln(markdown ? '```' : '');
    }
  }
}

/// Пишет отчёт в файл.
class ReportWriter {
  const ReportWriter();

  /// Записывает [content] в [directory] под именем [fileName].
  ///
  /// Возвращает путь к созданному файлу.
  Future<File> write(
    Directory directory,
    String fileName,
    String content,
  ) async {
    if (!directory.existsSync()) {
      await directory.create(recursive: true);
    }
    final file = File('${directory.path}${Platform.pathSeparator}$fileName');
    return file.writeAsString(_withBomIfNeeded(fileName, content));
  }

  /// Добавляет метку порядка байтов (BOM) к текстовому отчёту на Windows.
  ///
  /// UTF-8 без BOM часть редакторов Windows читает как ANSI — и кириллица в
  /// отчёте превращается в кракозябры. С BOM файл определяется однозначно.
  /// JSON и Markdown не трогаем: там BOM мешает разбору.
  static String _withBomIfNeeded(String fileName, String content) {
    const bom = '\uFEFF';
    final isText = fileName.toLowerCase().endsWith('.txt');
    if (!isText || !Platform.isWindows) return content;
    if (content.startsWith(bom)) return content;
    return '$bom$content';
  }
}

/// Собирает тексты обращений под все адресаты.
class ComplaintSetBuilder {
  const ComplaintSetBuilder({this.builder = const ComplaintBuilder()});

  /// Сборщик текста.
  final ComplaintBuilder builder;

  /// Тексты обращений по всем адресатам.
  Map<ComplaintTarget, String> buildAll({
    required SiteCheckResult result,
    ApplicantDetails applicant = const ApplicantDetails(),
    EvidenceBundle? evidence,
    IpInfo? ipInfo,
    List<UnavailableHost> unavailableHosts = const [],
  }) {
    return {
      for (final target in ComplaintTarget.values)
        target: builder.build(
          result: result,
          target: target,
          applicant: applicant,
          evidence: evidence,
          ipInfo: ipInfo,
          unavailableHosts: unavailableHosts,
        ),
    };
  }
}
