import 'package:material_ui/material_ui.dart';

import 'l10n.dart';
import 'ui/home_page.dart';

void main() {
  runApp(const DpiCheckerApp());
}

/// Приложение: тёмная тема и переключатель языка RU/EN.
class DpiCheckerApp extends StatefulWidget {
  const DpiCheckerApp({super.key});

  @override
  State<DpiCheckerApp> createState() => _DpiCheckerAppState();
}

class _DpiCheckerAppState extends State<DpiCheckerApp> {
  Locale _locale = const Locale('ru');

  void _toggleLocale() {
    setState(() {
      _locale = _locale.languageCode == 'ru'
          ? const Locale('en')
          : const Locale('ru');
    });
  }

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings(_locale);

    return MaterialApp(
      title: 'DPI Checker',
      debugShowCheckedModeBanner: false,
      theme: _buildTheme(),
      locale: _locale,
      supportedLocales: const [Locale('ru'), Locale('en')],
      // Без этих делегатов MaterialLocalizations не знает про русский язык
      // и AppBar падает с «No MaterialLocalizations found».
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      home: StringsScope(
        strings: strings,
        child: HomePage(onToggleLocale: _toggleLocale),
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
