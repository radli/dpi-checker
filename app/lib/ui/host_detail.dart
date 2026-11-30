import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'result_view.dart';

/// Подробности проверки выбранного хоста: диагноз, находки, DNS, TLS, HTTP.
///
/// Отдельного поля ввода нет: хост выбирается из списка, поэтому подробности
/// всегда относятся к одному домену из него.
class HostDetailView extends StatelessWidget {
  const HostDetailView({
    required this.result,
    required this.running,
    required this.copied,
    required this.onCopyReport,
    required this.onRecheck,
    super.key,
  });

  /// Результат проверки выбранного хоста.
  final SiteCheckResult result;

  /// Идёт ли перепроверка.
  final bool running;

  /// Скопирован ли отчёт.
  final bool copied;

  /// Скопировать отчёт в буфер обмена.
  final VoidCallback onCopyReport;

  /// Проверить хост ещё раз.
  final VoidCallback onRecheck;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          result.host,
          style: theme.textTheme.titleLarge?.copyWith(
            fontWeight: FontWeight.w700,
          ),
        ),
        const SizedBox(height: 10),
        VerdictCard(result: result),
        Text(
          s.findingsTitle,
          style: theme.textTheme.titleMedium?.copyWith(
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 6),
        FindingsList(findings: result.verdict?.findings ?? const []),
        DnsAnswersCard(comparison: result.dnsComparison),
        TlsCard(results: result.tlsResults),
        HttpCard(result: result.httpResult),
        Row(
          children: [
            Expanded(
              child: FilledButton.tonalIcon(
                onPressed: onCopyReport,
                icon: Icon(copied ? Icons.check : Icons.copy),
                label: Text(copied ? s.copied : s.copyReport),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: OutlinedButton.icon(
                onPressed: running ? null : onRecheck,
                icon: const Icon(Icons.refresh),
                label: Text(s.retry),
              ),
            ),
          ],
        ),
      ],
    );
  }
}
