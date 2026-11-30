/// Конфигурация сборки: значения по умолчанию из файла в ресурсах.
library;

import 'dart:convert';

import 'package:dpi_core/dpi_core.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

/// Загружает конфиг из ресурсов сборки.
class AppConfig {
  const AppConfig._();

  /// Путь к файлу конфигурации внутри сборки.
  static const String assetPath = 'assets/config/default_config.json';

  /// Читает конфиг. Если файла нет или он сломан — берутся значения по
  /// умолчанию: приложение обязано запуститься в любом случае.
  static Future<CheckerConfig> load({AssetBundle? bundle}) async {
    try {
      final raw = await (bundle ?? rootBundle).loadString(assetPath);
      final decoded = jsonDecode(raw);
      if (decoded is Map) {
        return CheckerConfig.fromJson(decoded.cast<String, dynamic>());
      }
    } catch (_) {
      // Конфиг недоступен или повреждён — работаем на встроенных значениях.
    }
    return const CheckerConfig();
  }
}

/// Прокидывает конфиг в дерево виджетов.
class ConfigScope extends InheritedWidget {
  const ConfigScope({
    required this.config,
    required this.defaults,
    required this.onConfigChanged,
    required super.child,
    super.key,
  });

  /// Текущая конфигурация (может отличаться от [defaults] правками в UI).
  final CheckerConfig config;

  /// Значения из конфига сборки — к ним можно вернуться.
  final CheckerConfig defaults;

  /// Вызывается, когда пользователь изменил списки в настройках.
  final ValueChanged<CheckerConfig> onConfigChanged;

  static ConfigScope of(BuildContext context) {
    final scope = context.dependOnInheritedWidgetOfExactType<ConfigScope>();
    assert(scope != null, 'ConfigScope не найден в дереве виджетов');
    return scope!;
  }

  @override
  bool updateShouldNotify(ConfigScope oldWidget) => oldWidget.config != config;
}
