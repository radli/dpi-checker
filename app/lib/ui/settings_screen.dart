import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import '../config/app_config.dart';
import '../l10n.dart';

/// Экран настроек: списки доменов для проверки и контрольная группа.
///
/// Отдельного поля для ввода адреса в приложении нет: свой домен добавляется
/// в этот список, и дальше он проверяется вместе с остальными.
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
  late final List<TextEditingController> _targets = [
    for (final host in widget.config.targets) TextEditingController(text: host),
  ];
  late final List<TextEditingController> _control = [
    for (final host in widget.config.control) TextEditingController(text: host),
  ];

  @override
  void dispose() {
    for (final controller in [..._targets, ..._control]) {
      controller.dispose();
    }
    super.dispose();
  }

  void _apply() {
    final scope = ConfigScope.of(context);
    scope.onConfigChanged(
      widget.config.copyWith(
        targets: _values(_targets),
        control: _values(_control),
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

  /// Домены из полей: пустые строки в список не попадают.
  static List<String> _values(List<TextEditingController> controllers) {
    return [
      for (final controller in controllers)
        if (controller.text.trim().isNotEmpty) controller.text.trim(),
    ];
  }

  void _add(List<TextEditingController> controllers) {
    setState(() => controllers.add(TextEditingController()));
  }

  void _remove(List<TextEditingController> controllers, int index) {
    setState(() => controllers.removeAt(index).dispose());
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
              Text(
                s.listEditorHint,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 12),
              Text(s.targetsLabel, style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              _HostList(
                controllers: _targets,
                onAdd: () => _add(_targets),
                onRemove: (index) => _remove(_targets, index),
              ),
              const SizedBox(height: 14),
              Text(s.controlLabel, style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              _HostList(
                controllers: _control,
                onAdd: () => _add(_control),
                onRemove: (index) => _remove(_control, index),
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

/// Список доменов: каждый домен можно поправить или удалить.
class _HostList extends StatelessWidget {
  const _HostList({
    required this.controllers,
    required this.onAdd,
    required this.onRemove,
  });

  /// Поля со значениями списка.
  final List<TextEditingController> controllers;

  /// Добавить пустую строку.
  final VoidCallback onAdd;

  /// Удалить строку по номеру.
  final ValueChanged<int> onRemove;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (var i = 0; i < controllers.length; i++)
          Padding(
            padding: const EdgeInsets.only(bottom: 6),
            child: Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: controllers[i],
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 13,
                    ),
                    decoration: const InputDecoration(
                      isDense: true,
                      border: OutlineInputBorder(),
                    ),
                  ),
                ),
                IconButton(
                  tooltip: s.removeHost,
                  onPressed: () => onRemove(i),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
          ),
        Align(
          alignment: Alignment.centerLeft,
          child: TextButton.icon(
            onPressed: onAdd,
            icon: const Icon(Icons.add, size: 18),
            label: Text(s.addHost),
          ),
        ),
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
