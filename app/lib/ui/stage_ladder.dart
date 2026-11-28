import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';

/// «Лестница» этапов проверки: DNS → TCP → TLS → HTTP.
class StageLadder extends StatelessWidget {
  const StageLadder({
    required this.stages,
    required this.currentStage,
    this.running = false,
    super.key,
  });

  final List<StageResult> stages;

  /// Этап, который выполняется прямо сейчас.
  final ProbeStage? currentStage;

  final bool running;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);

    return Column(
      children: [
        for (final stage in ProbeStage.values)
          _StageRow(
            stage: stage,
            result: _resultFor(stage),
            isCurrent: running && currentStage == stage,
            pending: running && _isAfter(stage),
            theme: theme,
            strings: s,
          ),
      ],
    );
  }

  StageResult? _resultFor(ProbeStage stage) {
    for (final r in stages) {
      if (r.stage == stage) return r;
    }
    return null;
  }

  bool _isAfter(ProbeStage stage) {
    final index = ProbeStage.values.indexOf(stage);
    final currentIndex =
        currentStage == null ? -1 : ProbeStage.values.indexOf(currentStage!);
    return currentIndex >= 0 && index > currentIndex;
  }
}

class _StageRow extends StatelessWidget {
  const _StageRow({
    required this.stage,
    required this.result,
    required this.isCurrent,
    required this.pending,
    required this.theme,
    required this.strings,
  });

  final ProbeStage stage;
  final StageResult? result;
  final bool isCurrent;
  final bool pending;
  final ThemeData theme;
  final AppStrings strings;

  @override
  Widget build(BuildContext context) {
    final Color color;
    final IconData icon;
    final String title;

    if (result != null) {
      if (result!.ok) {
        color = const Color(0xFF2E7D32);
        icon = Icons.check_circle_outline;
      } else {
        color = const Color(0xFFC62828);
        icon = Icons.cancel_outlined;
      }
      title = stage.label;
    } else if (isCurrent) {
      color = theme.colorScheme.primary;
      icon = Icons.pending_outlined;
      title = stage.label;
    } else {
      color = theme.disabledColor;
      icon = Icons.remove_circle_outline;
      title = stage.label;
    }

    final duration = result?.duration;

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 26,
            height: 26,
            child: isCurrent
                ? CircularProgressIndicator(strokeWidth: 2.2, color: color)
                : Icon(icon, color: color, size: 24),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Text(
                      title,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w600,
                        color: pending ? theme.disabledColor : null,
                      ),
                    ),
                    const Spacer(),
                    if (duration != null)
                      Text(
                        '${duration.inMilliseconds} ms',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.disabledColor,
                        ),
                      ),
                  ],
                ),
                if (result?.detail != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Text(
                      result!.detail!,
                      style: theme.textTheme.bodySmall,
                    ),
                  ),
                if (result?.error != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Text(
                      result!.error!,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: const Color(0xFFC62828),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
