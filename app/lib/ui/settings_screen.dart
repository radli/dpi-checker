import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import '../config/app_config.dart';
import '../l10n.dart';

/// Экран настроек: списки доменов для проверки и контрольная группа.
///
/// Флаг «показывать советы по обходу блокировки» здесь не меняется: он приходит
/// из конфига сборки, иначе пользователь смог бы включить его сам.
class SettingsDialog extends StatefulWidget {
  const SettingsDialog({
    required this.config,
    required this.defaults,
    super.key,
  });

  /// Текущие значения.
  final CheckerConfig config;

  /// Значения из конфига сборки — к ним можно вернуться.
  final CheckerConfig defaults;

  @override
  State<SettingsDialog> createState() => _SettingsDialogState();
}

class _SettingsDialogState extends State<SettingsDialog> {
  late final TextEditingController _targets = TextEditingController(
    text: widget.config.targets.join('\n'),
  );
  late final TextEditingController _control = TextEditingController(
    text: widget.config.control.join('\n'),
  );

  @override
  void dispose() {
    _targets.dispose();
    _control.dispose();
    super.dispose();
  }

  void _apply() {
    final scope = ConfigScope.of(context);
    scope.onConfigChanged(
      widget.config.copyWith(
        targets: _parse(_targets.text),
        control: _parse(_control.text),
      ),
    );
    Navigator.of(context).pop();
  }

  void _reset() {
    final scope = ConfigScope.of(context);
    scope.onConfigChanged(
      widget.defaults.copyWith(
        targets: widget.defaults.targets,
        control: widget.defaults.control,
      ),
    );
    Navigator.of(context).pop();
  }

  static List<String> _parse(String text) {
    return [
      for (final line in text.split('\n'))
        if (line.trim().isNotEmpty) line.trim(),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);

    return AlertDialog(
      title: Text(s.settingsTitle),
      content: SizedBox(
        width: 460,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(s.targetsLabel, style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              TextField(
                controller: _targets,
                maxLines: 6,
                minLines: 3,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                decoration: InputDecoration(
                  hintText: s.onePerLineHint,
                  border: const OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 14),
              Text(s.controlLabel, style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              TextField(
                controller: _control,
                maxLines: 6,
                minLines: 3,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                decoration: InputDecoration(
                  hintText: s.onePerLineHint,
                  border: const OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              Text(
                s.bypassAdviceNote,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(s.cancel),
        ),
        TextButton(onPressed: _reset, child: Text(s.resetToDefaults)),
        FilledButton(onPressed: _apply, child: Text(s.save)),
      ],
    );
  }
}

/// Открывает окно настроек и применяет изменения.
Future<void> showSettings(BuildContext context, CheckerConfig defaults) {
  final scope = ConfigScope.of(context);
  return showDialog<void>(
    context: context,
    builder: (_) => SettingsDialog(
      config: scope.config,
      defaults: defaults,
    ),
  );
}
