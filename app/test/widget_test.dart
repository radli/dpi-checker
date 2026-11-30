import 'package:dpi_checker/config/app_config.dart';
import 'package:dpi_checker/l10n.dart';
import 'package:dpi_checker/main.dart';
import 'package:dpi_checker/ui/batch_view.dart';
import 'package:dpi_checker/ui/stage_ladder.dart';
import 'package:dpi_core/dpi_core.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  /// Загружает приложение и падает сразу, если при отрисовке было исключение.
  Future<void> pumpApp(WidgetTester tester) async {
    await tester.pumpWidget(const DpiCheckerApp());
    final exception = tester.takeException();
    expect(exception, isNull, reason: 'исключение при отрисовке: $exception');
  }

  testWidgets('показывает поле ввода и кнопку проверки', (tester) async {
    await pumpApp(tester);

    expect(find.text('DPI Checker'), findsOneWidget);
    expect(find.byType(TextField), findsOneWidget);
    expect(find.text('Проверить'), findsOneWidget);
  });

  testWidgets('переключатель языка меняет подписи RU → EN', (tester) async {
    await pumpApp(tester);

    expect(find.text('Проверить'), findsOneWidget);

    await tester.tap(find.byIcon(Icons.translate));
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(find.text('Check'), findsOneWidget);
    expect(find.text('Проверить'), findsNothing);
  });

  testWidgets('лестница этапов видна сразу', (tester) async {
    await pumpApp(tester);

    expect(find.byType(StageLadder), findsOneWidget);
    expect(find.text('DNS'), findsOneWidget);
    expect(find.text('TCP'), findsOneWidget);
    expect(find.text('TLS'), findsOneWidget);
    expect(find.text('HTTP'), findsOneWidget);
  });

  group('Конфигурация сборки', () {
    test('читается из ресурсов и содержит списки по умолчанию', () async {
      final config = await AppConfig.load();

      expect(config.targets, isNotEmpty);
      expect(config.control, contains('ya.ru'));
      expect(config.includeBypassAdvice, isFalse,
          reason: 'советы по обходу по умолчанию выключены');
      expect(config.recommendationsEnabled, isTrue);
    });

    testWidgets('списки видны на главном экране и редактируются',
        (tester) async {
      await tester.pumpWidget(
        const DpiCheckerApp(
          config: CheckerConfig(
            targets: ['a.ru', 'b.ru'],
            control: ['ya.ru'],
          ),
        ),
      );

      expect(find.text('Проверяемые домены: 2 домена'), findsOneWidget);
      expect(find.text('Контрольные домены: 1 домен'), findsOneWidget);

      await tester.tap(find.text('Настроить списки'));
      await tester.pumpAndSettle();

      expect(find.text('Настройки'), findsOneWidget);
      expect(find.text('a.ru\nb.ru'), findsOneWidget);
      expect(
        find.textContaining('задаются конфигом сборки'),
        findsOneWidget,
        reason: 'флаг обходных советов пользователю не показываем',
      );
    });

    testWidgets('на главном экране есть кнопка пакетной проверки',
        (tester) async {
      await pumpApp(tester);

      expect(find.text('Проверить список'), findsOneWidget);
    });

    testWidgets('сводка показывает счётчики и проблемные хосты',
        (tester) async {
      final result = BatchCheckResult(
        items: [
          const BatchItem(host: 'ok.ru', status: BatchStatus.available),
          BatchItem(
            host: 'blocked.ru',
            status: BatchStatus.blocked,
            verdict: Verdict(
              kind: BlockKind.dnsBlocked,
              confidence: 0.9,
              summary: '',
            ),
          ),
        ],
        control: const [
          BatchItem(host: 'ya.ru', status: BatchStatus.available),
        ],
        summary: const BatchSummary(
          total: 2,
          available: 1,
          blocked: 1,
          controlTotal: 1,
          controlAvailable: 1,
        ),
        startedAt: DateTime(2026),
        finishedAt: DateTime(2026),
      );

      await tester.pumpWidget(
        MaterialApp(
          home: StringsScope(
            strings: const AppStrings(Locale('ru')),
            child: BatchResultView(result: result),
          ),
        ),
      );

      expect(find.text('1 доступно'), findsOneWidget);
      expect(find.text('1 заблокировано'), findsOneWidget);
      expect(find.text('blocked.ru'), findsOneWidget);
      expect(find.textContaining('сеть работает'), findsOneWidget);
    });

    testWidgets('изменённый список применяется', (tester) async {
      await tester.pumpWidget(
        const DpiCheckerApp(
          config: CheckerConfig(targets: ['a.ru'], control: ['ya.ru']),
        ),
      );

      await tester.tap(find.text('Настроить списки'));
      await tester.pumpAndSettle();

      await tester.enterText(find.widgetWithText(TextField, 'a.ru'), 'c.ru');
      await tester.tap(find.text('Сохранить'));
      await tester.pumpAndSettle();

      expect(find.text('Проверяемые домены: 1 домен'), findsOneWidget);
    });
  });
}
