import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';

/// Итог пакетной проверки: сводка и список хостов.
class BatchResultView extends StatelessWidget {
  const BatchResultView({
    required this.result,
    this.selectedHost,
    this.onSelect,
    super.key,
  });

  final BatchCheckResult result;

  /// Хост, который выбран для подробностей и сбора улик.
  final String? selectedHost;

  /// Выбор хоста из списка.
  final ValueChanged<String>? onSelect;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);
    final summary = result.summary;

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.batchTitle,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                _CountChip(
                  label: s.batchAvailable,
                  count: summary.available,
                  color: const Color(0xFF2E7D32),
                ),
                _CountChip(
                  label: s.batchBlocked,
                  count: summary.blocked,
                  color: const Color(0xFFC62828),
                ),
                _CountChip(
                  label: s.batchDegraded,
                  count: summary.degraded,
                  color: const Color(0xFFF9A825),
                ),
                _CountChip(
                  label: s.batchDown,
                  count: summary.down,
                  color: const Color(0xFFC62828),
                ),
              ],
            ),
            if (summary.controlTotal > 0) ...[
              const SizedBox(height: 10),
              Text(
                s.batchControl(
                  summary.controlAvailable,
                  summary.controlTotal,
                  summary.networkWorks,
                ),
                style: theme.textTheme.bodySmall?.copyWith(
                  color: summary.networkWorks
                      ? const Color(0xFF2E7D32)
                      : const Color(0xFFC62828),
                  fontWeight: FontWeight.w600,
                ),
              ),
            ],
            const SizedBox(height: 10),
            Text(
              s.batchSelectHint,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 12),
            for (final item in result.items)
              _BatchRow(
                item: item,
                selected: _isSelected(item.host),
                onSelect: onSelect,
              ),
            if (result.control.isNotEmpty) ...[
              const SizedBox(height: 12),
              Text(
                s.batchControlGroup,
                style: theme.textTheme.labelSmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 4),
              for (final item in result.control)
                _BatchRow(
                  item: item,
                  selected: _isSelected(item.host),
                  onSelect: onSelect,
                ),
            ],
          ],
        ),
      ),
    );
  }

  /// Выбран ли этот хост.
  bool _isSelected(String host) {
    final selected = selectedHost;
    if (selected == null) return false;
    return selected.toLowerCase() == host.toLowerCase();
  }
}

class _CountChip extends StatelessWidget {
  const _CountChip({
    required this.label,
    required this.count,
    required this.color,
  });

  final String label;
  final int count;
  final Color color;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Text(
        '$count $label',
        style: theme.textTheme.bodySmall?.copyWith(
          color: color,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }
}

class _BatchRow extends StatelessWidget {
  const _BatchRow({
    required this.item,
    this.selected = false,
    this.onSelect,
  });

  final BatchItem item;

  /// Выбран ли этот хост.
  final bool selected;

  /// Обработчик выбора хоста.
  final ValueChanged<String>? onSelect;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final color = switch (item.status) {
      BatchStatus.available => const Color(0xFF2E7D32),
      BatchStatus.blocked => const Color(0xFFC62828),
      BatchStatus.degraded => const Color(0xFFF9A825),
      BatchStatus.down => const Color(0xFFC62828),
    };

    final row = Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            switch (item.status) {
              BatchStatus.available => Icons.check_circle_outline,
              BatchStatus.blocked => Icons.block,
              BatchStatus.degraded => Icons.help_outline,
              BatchStatus.down => Icons.remove_circle_outline,
            },
            size: 16,
            color: color,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  item.host,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  item.shortVerdict,
                  style: theme.textTheme.bodySmall?.copyWith(color: color),
                ),
              ],
            ),
          ),
          if (selected)
            Icon(
              Icons.chevron_right,
              size: 18,
              color: theme.colorScheme.primary,
            ),
        ],
      ),
    );

    final callback = onSelect;
    if (callback == null) return row;

    // Строка нажимается: список — единственный источник адресов, из него же
    // выбирается домен для подробностей и сбора улик.
    return Material(
      color: selected
          ? theme.colorScheme.primary.withValues(alpha: 0.12)
          : Colors.transparent,
      borderRadius: BorderRadius.circular(8),
      child: InkWell(
        borderRadius: BorderRadius.circular(8),
        onTap: () => callback(item.host),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          child: row,
        ),
      ),
    );
  }
}
