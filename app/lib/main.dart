import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import 'config/app_config.dart';
import 'l10n.dart';
import 'ui/home_page.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final config = await AppConfig.load();
  runApp(DpiCheckerApp(config: config));
}

/// Приложение: тёмная тема и переключатель языка RU/EN.
class DpiCheckerApp extends StatefulWidget {
  const DpiCheckerApp({this.config = const CheckerConfig(), super.key});

  /// Конфигурация сборки: значения по умолчанию для списков и рекомендаций.
  final CheckerConfig config;

  @override
  State<DpiCheckerApp> createState() => _DpiCheckerAppState();
}

class _DpiCheckerAppState extends State<DpiCheckerApp> {
  Locale _locale = const Locale('ru');
  late CheckerConfig _config = widget.config;

  void _toggleLocale() {
    setState(() {
      _locale = _locale.languageCode == 'ru'
          ? const Locale('en')
          : const Locale('ru');
    });
  }

  void _setConfig(CheckerConfig value) {
    setState(() => _config = value);
  }

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings(_locale);

    // Scope лежат выше MaterialApp: иначе диалоги, открытые поверх него, не
    // найдут ни строки, ни конфиг.
    return ConfigScope(
      config: _config,
      defaults: widget.config,
      onConfigChanged: _setConfig,
      child: StringsScope(
        strings: strings,
        child: MaterialApp(
          title: 'DPI Checker',
          debugShowCheckedModeBanner: false,
          theme: _buildTheme(),
          locale: _locale,
          supportedLocales: const [Locale('ru'), Locale('en')],
          // Без этих делегатов MaterialLocalizations не знает про русский язык
          // и AppBar падает с «No MaterialLocalizations found».
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          home: HomePage(onToggleLocale: _toggleLocale),
        ),
      ),
    );
  }

  ThemeData _buildTheme() {
    final scheme = ColorScheme.fromSeed(
      seedColor: const Color(0xFF4C7DF0),
      brightness: Brightness.dark,
    );

    return ThemeData(
      colorScheme: scheme,
      useMaterial3: true,
      scaffoldBackgroundColor: scheme.surface,
      cardTheme: CardThemeData(
        elevation: 0,
        color: scheme.surfaceContainerHigh,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: scheme.surfaceContainerHighest,
      ),
    );
  }
}
