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
import 'host_detail.dart';
import 'settings_screen.dart';
import 'stage_ladder.dart';

/// Главный экран: список проверяемых доменов, сводка и результаты.
///
/// Отдельного поля для адреса нет: проверяются домены из списка, а свой
/// ресурс пользователь добавляет в этот же список.
class HomePage extends StatefulWidget {
  const HomePage({required this.onToggleLocale, super.key});

  /// Переключатель языка RU/EN.
  final VoidCallback onToggleLocale;

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  /// Контроллер пересоздаётся, если изменился конфиг: в него попадают
  /// таймауты, маркеры заглушек и правила показа рекомендаций.
  CheckController? _controller;
  BatchController? _batch;
  EvidenceController? _evidence;
  CheckerConfig? _appliedConfig;
  bool _copied = false;

  /// Хост, выбранный из списка: по нему показываются подробности и улики.
  String? _selectedHost;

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
      _selectedHost = null;
    }
  }

  @override
  void dispose() {
    _controller?.dispose();
    _batch?.dispose();
    _evidence?.dispose();
    super.dispose();
  }

  /// Проверяет весь список ресурсов из конфига.
  Future<void> _runBatch() async {
    final config = ConfigScope.of(context).config;
    await _batch?.run(targets: config.targets, control: config.control);
    if (!mounted) return;

    final result = _batch?.result;
    if (result == null) return;

    // Список недоступных доменов уходит в текст обращения.
    _evidence?.attachUnavailableHosts(_unavailableHosts(result));

    // Сначала показываем проблемный домен: с него чаще всего и начинают.
    final picked = _pickHost(result);
    if (picked != null) _select(picked);
  }

  /// Хост, который стоит показать сразу: проблемный, а если таких нет —
  /// первый из списка.
  String? _pickHost(BatchCheckResult result) {
    final problems = result.problems;
    if (problems.isNotEmpty) return problems.first.host;
    if (result.items.isNotEmpty) return result.items.first.host;
    return null;
  }

  /// Выбирает хост из списка: по нему показываются подробности и улики.
  void _select(String host) {
    setState(() {
      _selectedHost = host;
      _copied = false;
    });
    final result = _resultFor(host);
    if (result != null) _evidence?.attachResult(result);
  }

  /// Результат проверки хоста: свежая перепроверка важнее результата из
  /// пакетного прогона — она показывает, что изменилось с момента списка.
  SiteCheckResult? _resultFor(String host) {
    final fresh = _controller?.result;
    if (fresh != null && _sameHost(fresh.host, host)) return fresh;

    final batch = _batch?.result;
    if (batch == null) return null;
    for (final item in [...batch.items, ...batch.control]) {
      if (_sameHost(item.host, host)) return item.result;
    }
    return null;
  }

  /// Результат по выбранному хосту.
  SiteCheckResult? get _selectedResult {
    final host = _selectedHost;
    if (host == null) return null;
    return _resultFor(host);
  }

  /// Перепроверяет выбранный хост: адреса берутся из списка, но иногда
  /// нужно посмотреть, что изменилось с момента прогона.
  Future<void> _recheckSelected() async {
    final host = _selectedHost;
    if (host == null) return;
    FocusScope.of(context).unfocus();
    await _controller!.run(host);
    if (!mounted) return;
    final result = _controller?.result;
    if (result != null) _evidence?.attachResult(result);
  }

  /// Собирает улики по выбранному хосту.
  ///
  /// Технические улики снимаются по одному домену: тот, который выбран.
  Future<void> _collectEvidence() async {
    final result = _selectedResult;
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
    final result = _selectedResult;
    if (result == null) return;
    await Clipboard.setData(
      ClipboardData(
        text: buildReport(
          result,
          evidence: _evidence?.bundle,
          ipInfo: _evidence?.ipInfo,
          unavailableHosts: _evidence?.unavailableHosts ?? const [],
        ),
      ),
    );
    if (!mounted) return;
    setState(() => _copied = true);
    Future<void>.delayed(const Duration(seconds: 2), () {
      if (mounted) setState(() => _copied = false);
    });
  }

  /// Домены, которые не открылись: их перечисляют в обращении.
  ///
  /// Контрольная группа сюда не входит: она нужна для проверки сети, а не
  /// для жалобы.
  List<UnavailableHost> _unavailableHosts(BatchCheckResult result) {
    return [
      for (final item in result.items)
        if (item.status != BatchStatus.available)
          UnavailableHost(
            host: normalizeHost(item.host),
            reason: batchReason(item),
          ),
    ];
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
                if (result != null) {
                  return BatchResultView(
                    result: result,
                    selectedHost: _selectedHost,
                    onSelect: _select,
                  );
                }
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
                final result = _selectedResult;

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
                    if (result != null)
                      HostDetailView(
                        result: result,
                        running: _controller!.running,
                        copied: _copied,
                        onCopyReport: _copyReport,
                        onRecheck: _recheckSelected,
                      ),
                  ],
                );
              },
            ),
            const SizedBox(height: 16),
            AnimatedBuilder(
              animation: _evidence!,
              builder: (context, _) {
                final result = _selectedResult;
                if (result == null) return const SizedBox.shrink();

                return EvidenceView(
                  host: result.host,
                  complaints: _evidence!.complaints,
                  bundle: _evidence!.bundle,
                  ipInfo: _evidence!.ipInfo,
                  applicant: _evidence!.applicant,
                  running: _evidence!.running,
                  collectingIpInfo: _evidence!.collectingIpInfo,
                  unavailableHosts: _evidence!.unavailableHosts,
                  usesSystemUtilities: _evidence!.usesSystemUtilities,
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

/// Текст отчёта для копирования: тот же, что сохраняется в файл `.txt`.
String buildReport(
  SiteCheckResult result, {
  EvidenceBundle? evidence,
  IpInfo? ipInfo,
  List<UnavailableHost> unavailableHosts = const [],
}) {
  return const ReportExporter().toText(
    result,
    evidence: evidence,
    ipInfo: ipInfo,
    unavailableHosts: unavailableHosts,
  );
}

/// Приводит домен к виду, в котором его знает проверка: без схемы и пути.
String normalizeHost(String value) {
  var host = value.trim().toLowerCase();
  final scheme = host.indexOf('://');
  if (scheme >= 0) host = host.substring(scheme + 3);
  final slash = host.indexOf('/');
  if (slash >= 0) host = host.substring(0, slash);
  return host;
}

/// Сравнение доменов без учёта регистра и схемы.
bool _sameHost(String a, String b) => normalizeHost(a) == normalizeHost(b);

/// Что с доменом: вид блокировки или «не отвечает».
String batchReason(BatchItem item) {
  final verdict = item.verdict;
  if (verdict != null) {
    return '${verdict.kind.title} (${(verdict.confidence * 100).round()}%)';
  }
  return item.status.label;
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
            const SizedBox(height: 8),
            Text(
              s.listEditorHint,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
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
