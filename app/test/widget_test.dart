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

  testWidgets('отдельного поля ввода нет: адреса берутся из списка',
      (tester) async {
    await pumpApp(tester);

    expect(find.text('DPI Checker'), findsOneWidget);
    expect(
      find.byType(TextField),
      findsNothing,
      reason: 'свой домен добавляется в список, отдельного поля быть не должно',
    );
    expect(find.text('Проверить список'), findsOneWidget);
    expect(find.text('Настроить списки'), findsOneWidget);
  });

  testWidgets('переключатель языка меняет подписи RU → EN', (tester) async {
    await pumpApp(tester);

    expect(find.text('Проверить список'), findsOneWidget);

    await tester.tap(find.byIcon(Icons.translate));
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(find.text('Check list'), findsOneWidget);
    expect(find.text('Проверить список'), findsNothing);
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
      expect(find.text('a.ru'), findsOneWidget);
      expect(find.text('b.ru'), findsOneWidget);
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

    testWidgets('в списке можно добавить и удалить домен', (tester) async {
      await tester.pumpWidget(
        const DpiCheckerApp(
          config: CheckerConfig(targets: ['a.ru'], control: ['ya.ru']),
        ),
      );

      await tester.tap(find.text('Настроить списки'));
      await tester.pumpAndSettle();

      // Добавляем свой домен в список проверяемых.
      await tester.tap(find.text('Добавить домен').first);
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField).at(1), 'new.ru');
      await tester.tap(find.text('Сохранить'));
      await tester.pumpAndSettle();

      expect(find.text('Проверяемые домены: 2 домена'), findsOneWidget);

      // Удаляем домен из списка.
      await tester.tap(find.text('Настроить списки'));
      await tester.pumpAndSettle();
      await tester.tap(find.byIcon(Icons.close).first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Сохранить'));
      await tester.pumpAndSettle();

      expect(find.text('Проверяемые домены: 1 домен'), findsOneWidget);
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

    testWidgets('домен в списке выбирается для подробностей', (tester) async {
      final result = BatchCheckResult(
        items: const [
          BatchItem(host: 'ok.ru', status: BatchStatus.available),
          BatchItem(host: 'blocked.ru', status: BatchStatus.blocked),
        ],
        control: const [],
        summary: const BatchSummary(total: 2, available: 1, blocked: 1),
        startedAt: DateTime(2026),
        finishedAt: DateTime(2026),
      );
      String? selected;

      await tester.pumpWidget(
        MaterialApp(
          home: StringsScope(
            strings: const AppStrings(Locale('ru')),
            child: Scaffold(
              body: BatchResultView(
                result: result,
                onSelect: (host) => selected = host,
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('blocked.ru'));
      await tester.pumpAndSettle();

      expect(selected, 'blocked.ru');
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
            task: const DiagnosticCommand(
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
                    unavailableHosts: const [
                      UnavailableHost(
                        host: 'blocked.ru',
                        reason: 'Фильтрация по SNI (90%)',
                      ),
                    ],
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

      // Домен, по которому снимаются улики, и список недоступных доменов.
      expect(find.text('Домен для улик: example.org'), findsOneWidget);
      expect(find.text('Недоступные домены: 1'), findsOneWidget);
      expect(
        find.textContaining('blocked.ru — Фильтрация по SNI (90%)'),
        findsOneWidget,
      );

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

    testWidgets('на устройстве без утилит подсказка не обещает ping',
        (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          home: StringsScope(
            strings: const AppStrings(Locale('ru')),
            child: Scaffold(
              body: ListView(
                children: [
                  EvidenceView(
                    host: 'example.org',
                    complaints: const {},
                    bundle: null,
                    ipInfo: null,
                    applicant: const ApplicantDetails(),
                    running: false,
                    collectingIpInfo: false,
                    unavailableHosts: const [],
                    usesSystemUtilities: false,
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

      expect(
        find.textContaining('Системных утилит на этом устройстве нет'),
        findsOneWidget,
      );
      expect(
        find.textContaining('вместо ping измеряется задержка'),
        findsOneWidget,
        reason: 'вместо недоступного ping приложение честно обещает TCP-замер',
      );
      expect(
        find.textContaining('(ping, traceroute, curl)'),
        findsNothing,
        reason: 'обещать вывод системных утилит на Android нечем',
      );
    });

    testWidgets('составной ввод в поле ФИО не сбрасывается пересборкой',
        (tester) async {
      await tester.pumpWidget(const _ApplicantHarness());

      await tester.tap(find.widgetWithText(TextField, '[ФИО]'));
      await tester.pump();

      // Ввод через IME: значение с незавершённой композицией. Если форма
      // пересобирается и заново присваивает текст в контроллер, композиция
      // теряется и в поле попадает только одна буква.
      tester.testTextInput.updateEditingValue(
        const TextEditingValue(
          text: 'И',
          selection: TextSelection.collapsed(offset: 1),
          composing: TextRange(start: 0, end: 1),
        ),
      );
      await tester.pump();

      final field = tester.widget<TextField>(
        find.widgetWithText(TextField, '[ФИО]'),
      );
      expect(
        field.controller!.value.composing.isValid,
        isTrue,
        reason: 'незавершённый ввод должен сохраняться',
      );
      expect(field.controller!.text, 'И');
    });

    testWidgets('введённые данные доходят до текста обращения', (tester) async {
      await tester.pumpWidget(const _ApplicantHarness());

      await tester.enterText(find.widgetWithText(TextField, '[ФИО]'), 'Иванов');
      await tester.pumpAndSettle();

      expect(find.text('Иванов'), findsOneWidget);
      expect(
        find.textContaining('Иванов'),
        findsWidgets,
        reason: 'данные заявителя попадают в текст обращения',
      );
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

/// Форма заявителя, которая пересобирается при правке — как в приложении.
class _ApplicantHarness extends StatefulWidget {
  const _ApplicantHarness();

  @override
  State<_ApplicantHarness> createState() => _ApplicantHarnessState();
}

class _ApplicantHarnessState extends State<_ApplicantHarness> {
  ApplicantDetails _applicant = const ApplicantDetails();

  final _result = SiteCheckResult(
    url: 'https://example.org/',
    host: 'example.org',
    checkedAt: DateTime(2026),
    verdict: Verdict(
      kind: BlockKind.sniBlocked,
      confidence: 0.9,
      summary: 'Признаки фильтрации по имени домена.',
    ),
  );

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: StringsScope(
        strings: const AppStrings(Locale('ru')),
        child: Scaffold(
          body: ListView(
            children: [
              EvidenceView(
                host: 'example.org',
                complaints: const ComplaintSetBuilder()
                    .buildAll(result: _result, applicant: _applicant),
                bundle: null,
                ipInfo: null,
                applicant: _applicant,
                running: false,
                collectingIpInfo: false,
                unavailableHosts: const [],
                onCollect: () {},
                onCollectIpInfo: () {},
                onApplicantChanged: (value) =>
                    setState(() => _applicant = value),
                onSaveReport: (_) {},
                onCopy: (_) {},
              ),
            ],
          ),
        ),
      ),
    );
  }
}
