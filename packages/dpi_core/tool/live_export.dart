/// Проверка выгрузки отчётов: файлы .txt, .md и .json должны записаться.
///
/// ```
/// dart run tool/live_export.dart
/// ```
library;

import 'dart:io';

import 'package:dpi_core/dpi_core.dart';

Future<void> main() async {
  final result = SiteCheckResult(
    url: 'https://example.org/',
    host: 'example.org',
    checkedAt: DateTime.now(),
    systemAddresses: const ['93.184.216.34'],
    referenceAddresses: const ['93.184.216.34'],
    verdict: Verdict(
      kind: BlockKind.sniBlocked,
      confidence: 0.85,
      summary: 'Признаки фильтрации по имени домена.',
      findings: const [
        Finding(
          kind: BlockKind.sniBlocked,
          title: 'Фильтрация по имени домена (SNI)',
          detail: 'Рукопожатие с настоящим именем срывается.',
          evidence: ['SNI = настоящий домен: таймаут'],
          confidence: 0.85,
          severity: FindingSeverity.critical,
        ),
      ],
    ),
  );

  final bundle = EvidenceBundle(
    host: 'example.org',
    collectedAt: DateTime.now(),
    items: [
      EvidenceItem(
        command: const DiagnosticCommand(
          tool: EvidenceTool.ping,
          label: 'ping (4 пакета)',
          executable: 'ping',
          arguments: ['-c', '4', 'example.org'],
        ),
        outcome: const CommandOutcome(
          source: EvidenceSource.automatic,
          output: '4 packets transmitted, 4 packets received, 0.0% packet loss',
        ),
      ),
    ],
  );

  const ipInfo = IpInfo(
    ip: '203.0.113.5',
    operator: 'Ростелеком',
    asn: 'AS12345',
  );

  final exporter = const ReportExporter();
  final writer = const ReportWriter();
  final dir = Directory('${Directory.current.path}/../../build/scratch/export');

  for (final format in ReportFormat.values) {
    final content = exporter.build(
      format,
      result,
      evidence: bundle,
      ipInfo: ipInfo,
    );
    final file = await writer.write(
      dir,
      exporter.fileName(format, result.host),
      content,
    );
    stdout.writeln('${format.extension}: ${file.path} '
        '(${file.lengthSync()} байт)');
  }

  stdout.writeln();
  stdout.writeln('Текст обращения к провайдеру:');
  stdout.writeln('----------------------------------------');
  stdout.writeln(
    const ComplaintBuilder().build(
      result: result,
      target: ComplaintTarget.provider,
      applicant: const ApplicantDetails(
        fullName: 'Иванов Иван',
        email: 'ivan@example.com',
        phone: '+7 900 000-00-00',
        providerName: 'Ростелеком',
      ),
      evidence: bundle,
      ipInfo: ipInfo,
    ),
  );
}
