import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../config/app_config.dart';
import '../l10n.dart';
import '../state/batch_controller.dart';
import '../state/check_controller.dart';
import '../state/evidence_controller.dart';
import 'batch_view.dart';
import 'evidence_view.dart';
import 'result_view.dart';
import 'settings_screen.dart';
import 'stage_ladder.dart';

/// Главный экран: поле адреса, кнопка проверки и результат.
class HomePage extends StatefulWidget {
  const HomePage({required this.onToggleLocale, super.key});

  /// Переключатель языка RU/EN.
  final VoidCallback onToggleLocale;

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  final TextEditingController _url = TextEditingController(text: 'example.com');

  /// Контроллер пересоздаётся, если изменился конфиг: в него попадают
  /// таймауты, маркеры заглушек и правила показа рекомендаций.
  CheckController? _controller;
  BatchController? _batch;
  EvidenceController? _evidence;
  CheckerConfig? _appliedConfig;
  bool _copied = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final config = ConfigScope.of(context).config;
    if (_controller == null || _appliedConfig != config) {
      _controller?.dispose();
      _batch?.dispose();
      _evidence?.dispose();
      _controller = CheckController(config: config);
      _batch = BatchController(config: config);
      _evidence = EvidenceController(config: config);
      _appliedConfig = config;
    }
  }

  @override
  void dispose() {
    _url.dispose();
    _controller?.dispose();
    _batch?.dispose();
    _evidence?.dispose();
    super.dispose();
  }

  Future<void> _run() async {
    final input = _url.text.trim();
    if (input.isEmpty) return;
    FocusScope.of(context).unfocus();
    await _controller!.run(input);
    // Результат проверки нужен разделу доказательств: из него берутся факты
    // для текста обращения.
    final result = _controller?.result;
    if (result != null) _evidence?.attachResult(result);
  }

  /// Проверяет весь список ресурсов из конфига.
  Future<void> _runBatch() async {
    final config = ConfigScope.of(context).config;
    await _batch?.run(targets: config.targets, control: config.control);
  }

  /// Собирает улики по текущему результату проверки.
  Future<void> _collectEvidence() async {
    final result = _controller?.result;
    if (result == null) return;
    await _evidence?.collect(
      result.host,
      referenceAddress: result.referenceAddresses.isEmpty
          ? null
          : result.referenceAddresses.first,
    );
  }

  /// Сохраняет отчёт в файл.
  Future<void> _saveReport(ReportFormat format) async {
    final directory = await _evidence?.exportDirectory();
    if (directory == null || directory.isEmpty) return;
    final path = await _evidence?.saveReport(format, directory);
    if (!mounted || path == null) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('${AppStrings.of(context).evidenceSaved}: $path')),
    );
  }

  Future<void> _copyReport() async {
    final result = _controller?.result;
    if (result == null) return;
    await Clipboard.setData(ClipboardData(text: buildReport(result)));
    if (!mounted) return;
    setState(() => _copied = true);
    Future<void>.delayed(const Duration(seconds: 2), () {
      if (mounted) setState(() => _copied = false);
    });
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(
        title: Text(s.appTitle),
        actions: [
          IconButton(
            tooltip: s.isRu ? 'English' : 'Русский',
            onPressed: widget.onToggleLocale,
            icon: const Icon(Icons.translate),
          ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 32),
          children: [
            Text(
              s.tagline,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 14),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: TextField(
                    controller: _url,
                    keyboardType: TextInputType.url,
                    autocorrect: false,
                    textInputAction: TextInputAction.go,
                    onSubmitted: (_) => _run(),
                    decoration: InputDecoration(
                      labelText: s.urlHint,
                      border: const OutlineInputBorder(),
                      prefixIcon: const Icon(Icons.public),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                FilledButton.icon(
                  onPressed: _controller?.running ?? false ? null : _run,
                  icon: (_controller?.running ?? false)
                      ? const SizedBox(
                          width: 16,
                          height: 16,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.search),
                  label: Text((_controller?.running ?? false)
                      ? s.checking
                      : s.checkButton),
                  style: FilledButton.styleFrom(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 18,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),
            AnimatedBuilder(
              animation: _batch!,
              builder: (context, _) {
                return _ResourceListsCard(
                  onEdit: () => showSettings(
                    context,
                    ConfigScope.of(context).defaults,
                  ),
                  onCheck: _runBatch,
                  running: _batch?.running ?? false,
                  progressText: (_batch?.total ?? 0) > 0
                      ? '${_batch!.done} / ${_batch!.total}'
                      : null,
                  currentHost: _batch?.currentHost,
                  cooldownLeft: _batch?.cooldownLeft ?? Duration.zero,
                );
              },
            ),
            const SizedBox(height: 12),
            AnimatedBuilder(
              animation: _batch!,
              builder: (context, _) {
                final result = _batch?.result;
                if (result != null) return BatchResultView(result: result);
                final error = _batch?.error;
                if (error != null) {
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: Text(
                      error,
                      style:
                          TextStyle(color: Theme.of(context).colorScheme.error),
                    ),
                  );
                }
                return const SizedBox.shrink();
              },
            ),
            const SizedBox(height: 16),
            AnimatedBuilder(
              animation: _controller!,
              builder: (context, _) {
                final result = _controller?.result;

                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    if (_controller!.error != null)
                      Card(
                        color: theme.colorScheme.errorContainer,
                        child: Padding(
                          padding: const EdgeInsets.all(16),
                          child: Text(
                            '${s.invalidInput}\n${_controller!.error}',
                            style: theme.textTheme.bodyMedium,
                          ),
                        ),
                      ),
                    // Лестница этапов видна всегда: в покое — как план проверки.
                    Card(
                      margin: const EdgeInsets.only(bottom: 12),
                      child: Padding(
                        padding: const EdgeInsets.all(16),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              s.stagesTitle,
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 8),
                            StageLadder(
                              stages: result?.stages ?? const [],
                              currentStage: _controller!.currentStage,
                              running: _controller!.running,
                            ),
                          ],
                        ),
                      ),
                    ),
                    if (result != null) ...[
                      VerdictCard(result: result),
                      Text(
                        s.findingsTitle,
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 6),
                      FindingsList(
                        findings: result.verdict?.findings ?? const [],
                      ),
                      DnsAnswersCard(comparison: result.dnsComparison),
                      TlsCard(results: result.tlsResults),
                      HttpCard(result: result.httpResult),
                      Row(
                        children: [
                          Expanded(
                            child: FilledButton.tonalIcon(
                              onPressed: _copyReport,
                              icon: Icon(_copied ? Icons.check : Icons.copy),
                              label: Text(_copied ? s.copied : s.copyReport),
                            ),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: OutlinedButton.icon(
                              onPressed: _run,
                              icon: const Icon(Icons.refresh),
                              label: Text(s.retry),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ],
                );
              },
            ),
            const SizedBox(height: 16),
            AnimatedBuilder(
              animation: _evidence!,
              builder: (context, _) {
                final result = _controller?.result;
                if (result == null) return const SizedBox.shrink();

                return EvidenceView(
                  host: result.host,
                  complaints: _evidence!.complaints,
                  bundle: _evidence!.bundle,
                  ipInfo: _evidence!.ipInfo,
                  applicant: _evidence!.applicant,
                  running: _evidence!.running,
                  collectingIpInfo: _evidence!.collectingIpInfo,
                  onCollect: _collectEvidence,
                  onCollectIpInfo: () => _evidence!.collectIpInfo(),
                  onApplicantChanged: _evidence!.updateApplicant,
                  onSaveReport: _saveReport,
                  onCopy: (text) => Clipboard.setData(
                    ClipboardData(text: text),
                  ),
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}

/// Собирает текстовый отчёт по результату проверки.
String buildReport(SiteCheckResult result) {
  final buffer = StringBuffer()
    ..writeln('DPI Checker — ${result.url}')
    ..writeln('Проверено: ${result.checkedAt.toIso8601String()}')
    ..writeln();

  final verdict = result.verdict;
  if (verdict != null) {
    buffer
      ..writeln(
          'ДИАГНОЗ: ${verdict.kind.title} (уверенность ${(verdict.confidence * 100).round()}%)')
      ..writeln(verdict.summary)
      ..writeln();
    for (final f in verdict.findings) {
      buffer.writeln('- ${f.title}');
      if (f.detail != null) buffer.writeln('  ${f.detail}');
      for (final e in f.evidence) {
        buffer.writeln('  · $e');
      }
    }
    buffer.writeln();
  }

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

  final comparison = result.dnsComparison;
  if (comparison != null) {
    buffer
      ..writeln()
      ..writeln('DNS:');
    for (final e in comparison.responses.entries) {
      final addresses = e.value.uniqueAddresses;
      buffer.writeln(
        '- ${e.key}: '
        '${addresses.isEmpty ? 'нет адресов' : addresses.join(', ')}'
        '${e.value.ttl != null ? ' TTL ${e.value.ttl}' : ''}',
      );
    }
  }

  if (verdict != null && verdict.recommendations.isNotEmpty) {
    buffer
      ..writeln()
      ..writeln('РЕКОМЕНДАЦИИ:');
    for (final r in verdict.recommendations) {
      buffer.writeln('- $r');
    }
  }

  return buffer.toString();
}

/// Карточка со списками доменов: сколько настроено, кнопка правки и запуск
/// пакетной проверки.
class _ResourceListsCard extends StatelessWidget {
  const _ResourceListsCard({
    required this.onEdit,
    required this.onCheck,
    required this.running,
    required this.progressText,
    required this.currentHost,
    required this.cooldownLeft,
  });

  final VoidCallback onEdit;
  final VoidCallback onCheck;

  /// Идёт ли пакетная проверка.
  final bool running;

  /// «3 / 7» — сколько хостов проверено.
  final String? progressText;

  /// Хост, который проверяется сейчас.
  final String? currentHost;

  /// Сколько осталось до следующей проверки.
  final Duration cooldownLeft;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);
    final config = ConfigScope.of(context).config;
    final cooling = cooldownLeft > Duration.zero;

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.resourceLists,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 8),
            Text(
              '${s.targetsLabel}: ${config.targets.length} '
              '${s.plural(config.targets.length, 'домен', 'домена', 'доменов')}',
              style: theme.textTheme.bodySmall,
            ),
            Text(
              '${s.controlLabel}: ${config.control.length} '
              '${s.plural(config.control.length, 'домен', 'домена', 'доменов')}',
              style: theme.textTheme.bodySmall,
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              onPressed: running || cooling ? null : onCheck,
              icon: running
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.playlist_add_check),
              label: Text(running ? s.checkingList : s.checkList),
              style: FilledButton.styleFrom(
                minimumSize: const Size.fromHeight(42),
              ),
            ),
            if (running && progressText != null) ...[
              const SizedBox(height: 10),
              LinearProgressIndicator(minHeight: 4),
              const SizedBox(height: 6),
              Text(
                currentHost == null
                    ? '${s.batchProgress}: $progressText'
                    : '${s.batchProgress}: $progressText — $currentHost',
                style: theme.textTheme.bodySmall,
              ),
            ],
            if (cooling) ...[
              const SizedBox(height: 8),
              Text(
                '${s.batchCooldown}: ${_formatLeft(cooldownLeft)}',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: const Color(0xFFF9A825),
                ),
              ),
            ],
            const SizedBox(height: 10),
            OutlinedButton.icon(
              onPressed: onEdit,
              icon: const Icon(Icons.tune),
              label: Text(s.editLists),
            ),
          ],
        ),
      ),
    );
  }

  static String _formatLeft(Duration left) {
    final minutes = left.inMinutes;
    final seconds = left.inSeconds % 60;
    return '$minutes:${seconds.toString().padLeft(2, '0')}';
  }
}
