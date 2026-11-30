import 'package:dpi_checker/config/app_config.dart';
import 'package:dpi_checker/l10n.dart';
import 'package:dpi_checker/main.dart';
import 'package:dpi_checker/state/evidence_controller.dart';
import 'package:dpi_checker/ui/batch_view.dart';
import 'package:dpi_checker/ui/evidence_view.dart';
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

  group('Данные для провайдера', () {
    testWidgets('раздел показывает адресатов, улики и кнопки выгрузки',
        (tester) async {
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime(2026),
        items: [
          EvidenceItem(
            command: const DiagnosticCommand(
              tool: EvidenceTool.ping,
              label: 'ping (4 пакета)',
              executable: 'ping',
              arguments: ['-c', '4', 'example.org'],
            ),
            outcome: const CommandOutcome(
              source: EvidenceSource.automatic,
              output: '0% packet loss',
            ),
          ),
        ],
      );

      await tester.pumpWidget(
        MaterialApp(
          home: StringsScope(
            strings: const AppStrings(Locale('ru')),
            child: Scaffold(
              body: ListView(
                children: [
                  EvidenceView(
                    host: 'example.org',
                    complaints: {
                      ComplaintTarget.cmuSsoP:
                          'Обращение о признаках фильтрации',
                    },
                    bundle: bundle,
                    ipInfo: null,
                    applicant: const ApplicantDetails(),
                    running: false,
                    collectingIpInfo: false,
                    onCollect: () {},
                    onCollectIpInfo: () {},
                    onApplicantChanged: (_) {},
                    onSaveReport: (_) {},
                    onCopy: (_) {},
                  ),
                ],
              ),
            ),
          ),
        ),
      );

      expect(find.text('Данные для провайдера'), findsOneWidget);
      expect(find.text('Собрать улики'), findsOneWidget);
      expect(find.text('ping (4 пакета)'), findsOneWidget);
      expect(find.textContaining('0% packet loss'), findsOneWidget);

      // Адресаты обращения и кнопки выгрузки отчёта.
      expect(find.text('ЦМУ ССОП'), findsOneWidget);
      expect(find.text('ГРЧЦ'), findsOneWidget);
      expect(find.text('Роскомнадзор'), findsOneWidget);
      expect(find.text('Провайдер связи'), findsOneWidget);
      expect(find.text('Текст (.txt)'), findsOneWidget);
      expect(find.text('Markdown (.md)'), findsOneWidget);
      expect(find.text('JSON (.json)'), findsOneWidget);
    });

    testWidgets('раздел появляется только после проверки сайта',
        (tester) async {
      await pumpApp(tester);

      expect(find.text('Данные для провайдера'), findsNothing);
    });

    test('каталог выгрузки на настольной системе — «Загрузки»', () {
      final path = resolveExportDirectory(
        {'HOME': '/home/user'},
        isAndroid: false,
      );

      expect(path, '/home/user/Downloads');
    });

    test('каталог выгрузки на Windows берётся из USERPROFILE', () {
      final path = resolveExportDirectory(
        {'USERPROFILE': 'C:\\Users\\user'},
        isAndroid: false,
      );

      expect(path, contains('Downloads'));
      expect(path, contains('user'));
    });

    test('каталог выгрузки на Android — внешний каталог приложения', () {
      final path = resolveExportDirectory(
        {'HOME': '/data/user/0/ru.dpichecker.dpi_checker'},
        isAndroid: true,
      );

      expect(
        path,
        '/storage/emulated/0/Android/data/ru.dpichecker.dpi_checker/files',
      );
    });
  });
}
