import 'dart:convert';

import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

/// Проверка, о которой собираем улики.
SiteCheckResult buildResult({
  String host = 'example.org',
  BlockKind kind = BlockKind.sniBlocked,
  List<String> systemAddresses = const [],
  List<String> referenceAddresses = const [],
}) {
  return SiteCheckResult(
    url: 'https://$host/',
    host: host,
    checkedAt: DateTime.utc(2026, 11, 30, 12),
    systemAddresses: systemAddresses,
    referenceAddresses: referenceAddresses,
    verdict: Verdict(
      kind: kind,
      confidence: 0.85,
      summary: 'Признаки фильтрации по имени домена.',
      findings: const [
        Finding(
          kind: BlockKind.sniBlocked,
          title: 'Фильтрация по имени домена (SNI)',
          detail: 'Рукопожатие с настоящим именем срывается.',
          evidence: ['SNI = настоящий домен: таймаут'],
          confidence: 0.85,
          severity: FindingSeverity.critical,
        ),
      ],
      recommendations: const ['Обратитесь к оператору связи.'],
    ),
  );
}

/// Команда с заранее заданным выводом.
EvidenceItem buildItem({
  required EvidenceTool tool,
  required String output,
  String label = 'тест',
}) {
  return EvidenceItem(
    task: DiagnosticCommand(
      tool: tool,
      label: label,
      executable: 'echo',
      arguments: const ['test'],
    ),
    outcome: CommandOutcome(
      source: EvidenceSource.automatic,
      output: output,
      exitCode: 0,
    ),
  );
}

/// Проба приложения с заранее заданным выводом.
EvidenceItem buildProbe({
  required EvidenceTool tool,
  required String output,
  String label = 'проба',
  String? note,
}) {
  return EvidenceItem(
    task: AppProbe(
      tool: tool,
      label: label,
      description: 'Замер приложением',
      note: note,
    ),
    outcome: CommandOutcome(
      source: EvidenceSource.automatic,
      output: output,
    ),
  );
}

void main() {
  group('Команды сбора улик', () {
    test('для Windows используются ping -n и tracert', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.windows,
      ).forHost('example.org');

      final ping = commands.firstWhere((c) => c.tool == EvidenceTool.ping);
      expect(ping.commandLine, contains('ping -n 4'));

      final trace =
          commands.firstWhere((c) => c.tool == EvidenceTool.traceroute);
      expect(trace.executable, 'tracert');
      expect(trace.commandLine, contains('tracert -d'));
    });

    test('для macOS используются ping -c и traceroute', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.macos,
      ).forHost('example.org');

      final ping = commands.firstWhere((c) => c.tool == EvidenceTool.ping);
      expect(ping.commandLine, contains('ping -c 4'));

      final trace =
          commands.firstWhere((c) => c.tool == EvidenceTool.traceroute);
      expect(trace.executable, 'traceroute');
    });

    test('на macOS предупреждают про права администратора', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.macos,
      ).forHost('example.org');

      final trace =
          commands.firstWhere((c) => c.tool == EvidenceTool.traceroute);
      expect(trace.note, contains('прав администратора'));
    });

    test('на Android команд не строится: утилит в системе нет', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.android,
      ).forHost('example.org');

      expect(commands, isEmpty);
      expect(
        EvidenceCommandBuilder.hasSystemUtilities(HostPlatform.android),
        isFalse,
      );
      expect(
        EvidenceCommandBuilder.hasSystemUtilities(HostPlatform.windows),
        isTrue,
      );
    });

    test('при известном адресе из эталона добавляется запрос по адресу', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.windows,
      ).forHost('example.org', referenceAddress: '93.184.216.34');

      final viaAddress = commands.firstWhere(
        (c) => c.commandLine.contains('--resolve'),
      );
      expect(viaAddress.commandLine, contains('example.org:443:93.184.216.34'));
      expect(viaAddress.tool, EvidenceTool.http);
    });

    test('без адреса из эталона лишнего запроса нет', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.windows,
      ).forHost('example.org');

      expect(commands.any((c) => c.commandLine.contains('--resolve')), isFalse);
    });

    test('для каждого инструмента есть команда', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.windows,
      ).forHost('example.org');

      // TCP снимается только пробой приложения: отдельной системной утилиты
      // для «просто соединения» нет ни на одной платформе.
      for (final tool in EvidenceTool.values) {
        if (tool == EvidenceTool.tcp) continue;
        expect(commands.any((c) => c.tool == tool), isTrue,
            reason: 'нет команды для ${tool.id}');
      }
    });

    test('модель улики различает команду и пробу', () {
      const command = DiagnosticCommand(
        tool: EvidenceTool.ping,
        label: 'ping (4 пакета)',
        executable: 'ping',
        arguments: ['-c', '4', 'example.org'],
      );
      const probe = AppProbe(
        tool: EvidenceTool.tcp,
        label: 'TCP-соединение (замена ping)',
        description: 'Установление TCP-соединения до узла и задержка',
      );

      expect(command.sourceTitle, 'Команда');
      expect(command.sourceLine, 'ping -c 4 example.org');
      expect(probe.sourceTitle, 'Проба');
      expect(
          probe.sourceLine, 'Установление TCP-соединения до узла и задержка');
    });

    test('в отчёте команда и проба помечены по-разному', () {
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime.utc(2026, 11, 30, 12),
        items: [
          buildItem(tool: EvidenceTool.ping, output: '0% packet loss'),
          EvidenceItem(
            task: const AppProbe(
              tool: EvidenceTool.tcp,
              label: 'TCP-соединение (замена ping)',
              description: 'Задержка по установлению соединения',
            ),
            outcome: const CommandOutcome(
              source: EvidenceSource.automatic,
              output: 'Задержка: 42 мс',
            ),
          ),
        ],
      );

      final text =
          const ReportExporter().toText(buildResult(), evidence: bundle);
      expect(text, contains('Команда: echo test'));
      expect(text, contains('Проба: Задержка по установлению соединения'));
      expect(text, contains('Задержка: 42 мс'));
    });
  });

  group('Текст жалобы', () {
    const builder = ComplaintBuilder();

    test('содержит адресата, домен и факты проверки', () {
      final text = builder.build(
        result: buildResult(
          systemAddresses: const ['10.0.0.1'],
          referenceAddresses: const ['93.184.216.34'],
        ),
        target: ComplaintTarget.cmuSsoP,
      );

      expect(text, contains('ЦМУ ССОП'));
      expect(text, contains('supervising@noc.gov.ru'));
      expect(text, contains('example.org'));
      expect(text, contains('10.0.0.1'));
      expect(text, contains('93.184.216.34'));
      expect(text, contains('Фильтрация по SNI'));
    });

    test('незаполненные поля заменяются плейсхолдерами', () {
      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.roskomnadzor,
      );

      expect(text, contains('[ФИО]'));
      expect(text, contains('[e-mail]'));
      expect(text, contains('[телефон]'));
      expect(text, contains('[почтовый адрес]'));
      expect(text, contains('[название оператора]'));
    });

    test('заполненные данные подставляются', () {
      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.provider,
        applicant: const ApplicantDetails(
          fullName: 'Иванов Иван',
          email: 'ivan@example.com',
          phone: '+7 900 000-00-00',
          providerName: 'Ростелеком',
        ),
      );

      expect(text, contains('Иванов Иван'));
      expect(text, contains('ivan@example.com'));
      expect(text, contains('+7 900 000-00-00'));
      expect(text, contains('Ростелеком'));
      expect(text, isNot(contains('[ФИО]')));
    });

    test('формулировки осторожные: «признаки», а не «заблокирован»', () {
      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.grfc,
      );

      expect(text, contains('признаки фильтрации'));
      expect(text, isNot(contains('Домен заблокирован')));
    });

    test('просьба в ЦМУ ССОП и ГРЧЦ различается', () {
      final cmu = builder.build(
        result: buildResult(),
        target: ComplaintTarget.cmuSsoP,
      );
      final grfc = builder.build(
        result: buildResult(),
        target: ComplaintTarget.grfc,
      );

      expect(cmu, contains('оборудовании ТСПУ'));
      expect(grfc, isNot(contains('оборудовании ТСПУ')));
      expect(grfc, contains('ГРЧЦ'));
    });

    test('провайдеру просят номер заявки', () {
      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.provider,
      );

      expect(text, contains('номер заявки'));
    });

    test('улики попадают в текст обращения', () {
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime.utc(2026, 11, 30, 12),
        items: [
          buildItem(
            tool: EvidenceTool.ping,
            output: 'PING example.org (93.184.216.34): 56 data bytes',
            label: 'ping',
          ),
        ],
      );

      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.cmuSsoP,
        evidence: bundle,
      );

      expect(text, contains('Результаты технических проверок'));
      expect(text, contains('PING example.org'));
    });

    test('на телефоне в письме не обещают вывод ping и трассировки', () {
      // На Android системных утилит нет: обещать в письме вывод ping и
      // трассировки нельзя — такого файла не существует.
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime.utc(2026, 11, 30, 12),
        items: [
          buildProbe(
            tool: EvidenceTool.dns,
            output: 'Домен: example.org\nАдреса: 93.184.216.34',
            label: 'DNS (системный резолвер)',
          ),
          buildProbe(
            tool: EvidenceTool.tcp,
            output: 'Адрес: 93.184.216.34:443\nСоединение установлено.',
            label: 'TCP-соединение (замена ping)',
            note: 'ICMP-ping требует прав root и на телефоне недоступен, '
                'поэтому задержка измерена по установлению TCP-соединения.',
          ),
        ],
      );

      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.cmuSsoP,
        evidence: bundle,
      );

      expect(text, contains('Замеры выполнены самим приложением'));
      expect(text, contains('Трассировка маршрута не выполнялась'));
      expect(text, isNot(contains('вывод ping')));
      expect(text, isNot(contains('вывод ping и трассировки')));
      expect(text, contains('результаты замеров, выполненных приложением'));
      expect(text, contains('Проба: Замер приложением'));
    });

    test('вывод ping обещают только когда он действительно есть', () {
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime.utc(2026, 11, 30, 12),
        items: [
          buildItem(
            tool: EvidenceTool.ping,
            output: 'PING example.org (93.184.216.34): 56 data bytes',
            label: 'ping',
          ),
        ],
      );

      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.cmuSsoP,
        evidence: bundle,
      );

      expect(text, contains('вывод ping'));
      expect(text, isNot(contains('вывод ping и трассировки')));
    });

    test('без улик раздел приложений остаётся', () {
      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.cmuSsoP,
      );

      expect(text, contains('Приложения'));
    });

    test('собираются тексты под всех адресатов', () {
      final texts = const ComplaintSetBuilder().buildAll(
        result: buildResult(),
      );

      expect(texts.length, ComplaintTarget.values.length);
      for (final target in ComplaintTarget.values) {
        expect(texts[target], contains(target.title));
      }
    });

    test('для одного домена текст прежний: ресурс и обращение к нему', () {
      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.cmuSsoP,
        unavailableHosts: const [
          UnavailableHost(
              host: 'example.org', reason: 'Фильтрация по SNI (85%)'),
        ],
      );

      expect(text, contains('Ресурс: example.org'));
      expect(text, contains('При обращении к домену example.org'));
      expect(text, isNot(contains('Ресурсы:')));
    });

    test('несколько недоступных доменов перечисляются в обращении', () {
      final text = builder.build(
        result: buildResult(),
        target: ComplaintTarget.cmuSsoP,
        unavailableHosts: const [
          UnavailableHost(
              host: 'example.org', reason: 'Фильтрация по SNI (85%)'),
          UnavailableHost(
              host: 'blocked.ru', reason: 'Страница-заглушка РКН (90%)'),
          UnavailableHost(host: 'quiet.ru', reason: 'Не отвечает'),
        ],
      );

      expect(text, contains('Ресурсы: example.org, blocked.ru, quiet.ru'));
      expect(text, contains('- example.org — Фильтрация по SNI (85%)'));
      expect(text, contains('- blocked.ru — Страница-заглушка РКН (90%)'));
      expect(text, contains('- quiet.ru — Не отвечает'));
    });

    test('подробности проверки относятся к одному домену', () {
      final text = builder.build(
        result: buildResult(
          systemAddresses: const ['10.0.0.1'],
          referenceAddresses: const ['93.184.216.34'],
        ),
        target: ComplaintTarget.cmuSsoP,
        unavailableHosts: const [
          UnavailableHost(
              host: 'example.org', reason: 'Фильтрация по SNI (85%)'),
          UnavailableHost(
              host: 'blocked.ru', reason: 'Страница-заглушка РКН (90%)'),
        ],
      );

      expect(
        text,
        contains(
            'Подробные результаты проверки приведены по домену example.org'),
      );
      // DNS-адреса относятся только к основному домену.
      expect(text, contains('10.0.0.1'));
      expect(text, contains('93.184.216.34'));
    });

    test('тексты под всех адресатов получают список доменов', () {
      final texts = const ComplaintSetBuilder().buildAll(
        result: buildResult(),
        unavailableHosts: const [
          UnavailableHost(
              host: 'example.org', reason: 'Фильтрация по SNI (85%)'),
          UnavailableHost(
              host: 'blocked.ru', reason: 'Страница-заглушка РКН (90%)'),
        ],
      );

      for (final target in ComplaintTarget.values) {
        expect(texts[target], contains('blocked.ru'));
      }
    });
  });

  group('Экспорт отчётов', () {
    const exporter = ReportExporter();

    test('текстовый отчёт содержит диагноз и адреса DNS', () {
      final text = exporter.toText(
        buildResult(
          systemAddresses: const ['10.0.0.1'],
          referenceAddresses: const ['93.184.216.34'],
        ),
      );

      expect(text, contains('ДИАГНОЗ'));
      expect(text, contains('Фильтрация по SNI'));
      expect(text, contains('10.0.0.1'));
    });

    test('Markdown-отчёт помечен разметкой', () {
      final md = exporter.toMarkdown(buildResult());

      expect(md, startsWith('# Отчёт о проверке'));
      expect(md, contains('## Этапы'));
      expect(md, contains('| Этап | Результат |'));
    });

    test('JSON-отчёт разбирается и содержит вердикт', () {
      final json = exporter.toJson(buildResult());

      expect(json, contains('"kind": "sni_blocked"'));
      expect(json, contains('"title": "Фильтрация по имени домена (SNI)"'));
    });

    test('отчёт перечисляет недоступные домены', () {
      const hosts = [
        UnavailableHost(host: 'example.org', reason: 'Фильтрация по SNI (85%)'),
        UnavailableHost(
            host: 'blocked.ru', reason: 'Страница-заглушка РКН (90%)'),
      ];

      final text = exporter.toText(buildResult(), unavailableHosts: hosts);
      final md = exporter.toMarkdown(buildResult(), unavailableHosts: hosts);
      final json = exporter.toJson(buildResult(), unavailableHosts: hosts);

      expect(text, contains('НЕДОСТУПНЫЕ РЕСУРСЫ'));
      expect(text, contains('- blocked.ru — Страница-заглушка РКН (90%)'));
      expect(md, contains('## Недоступные ресурсы'));
      expect(md, contains('**blocked.ru** — Страница-заглушка РКН (90%)'));
      expect(json, contains('"unavailableHosts"'));
      expect(json, contains('"host": "blocked.ru"'));
    });

    test('выбирается формат по запросу', () {
      expect(
        exporter.build(ReportFormat.json, buildResult()),
        startsWith('{'),
      );
      expect(
        exporter.build(ReportFormat.markdown, buildResult()),
        startsWith('#'),
      );
      expect(
        exporter.build(ReportFormat.text, buildResult()),
        startsWith('DPI Checker'),
      );
    });

    test('имя файла безопасное и с нужным расширением', () {
      final name = exporter.fileName(ReportFormat.markdown, 'пример.рф');

      expect(name, contains('.md'));
      expect(name, isNot(contains(' ')));
      expect(name, contains('dpi-checker'));
    });

    test('улики попадают в экспорт', () {
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime.utc(2026, 11, 30, 12),
        items: [
          buildItem(
            tool: EvidenceTool.ping,
            output: '0% packet loss',
            label: 'ping',
          ),
        ],
      );

      final text = exporter.toText(buildResult(), evidence: bundle);
      expect(text, contains('ПРИЛОЖЕНИЯ'));
      expect(text, contains('0% packet loss'));

      final json = exporter.toJson(buildResult(), evidence: bundle);
      expect(json, contains('0% packet loss'));
    });

    test('IP-информация попадает в отчёт', () {
      const ipInfo = IpInfo(
        ip: '203.0.113.5',
        operator: 'Ростелеком',
        asn: 'AS12345',
      );

      final text = exporter.toText(buildResult(), ipInfo: ipInfo);
      expect(text, contains('203.0.113.5'));
      expect(text, contains('AS12345'));
    });
  });

  group('Модели улик', () {
    test('пустой вывод не считается пригодным', () {
      const outcome = CommandOutcome(
        source: EvidenceSource.automatic,
        output: '   ',
      );
      expect(outcome.isUsable, isFalse);
    });

    test('ошибка запуска помечается как сбой', () {
      const outcome = CommandOutcome(
        source: EvidenceSource.failed,
        output: '',
        error: 'не найдено',
      );
      expect(outcome.isUsable, isFalse);
      expect(outcome.error, 'не найдено');
    });

    test('ручной вывод считается пригодным', () {
      const outcome = CommandOutcome(
        source: EvidenceSource.manual,
        output: 'PING ok',
      );
      expect(outcome.isUsable, isTrue);
    });

    test('улики фильтруются по инструменту', () {
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime.utc(2026),
        items: [
          buildItem(tool: EvidenceTool.ping, output: 'a'),
          buildItem(tool: EvidenceTool.http, output: 'b'),
        ],
      );

      expect(bundle.byTool(EvidenceTool.ping).length, 1);
      expect(bundle.byTool(EvidenceTool.http).length, 1);
      expect(bundle.byTool(EvidenceTool.dns), isEmpty);
      expect(bundle.hasUsableOutput, isTrue);
    });

    test('замена улики не плодит дубликаты', () {
      final bundle = EvidenceBundle(
        host: 'example.org',
        collectedAt: DateTime.utc(2026),
        items: [
          buildItem(tool: EvidenceTool.ping, output: 'старое'),
        ],
      );

      final updated = bundle.replace(
        buildItem(tool: EvidenceTool.ping, output: 'новое'),
      );

      expect(updated.items.length, 1);
      expect(updated.items.single.outcome.output, 'новое');
    });
  });

  group('Запуск команд', () {
    test('нет программы — понятное сообщение без служебных путей', () async {
      final outcome = await const CommandRunner().run(
        const DiagnosticCommand(
          tool: EvidenceTool.tls,
          label: 'openssl',
          executable: 'no-such-program-dpi-checker',
          arguments: ['-x'],
        ),
      );

      expect(outcome.source, EvidenceSource.failed);
      expect(outcome.error, contains('не найдена в системе'));
      expect(
        outcome.error,
        isNot(contains('(at ')),
        reason: 'служебный путь исходников Dart пользователю не нужен',
      );
      expect(outcome.error, isNot(contains('process_win.cc')));
      expect(
        outcome.missingProgram,
        isTrue,
        reason: 'по такому отказу приложение понимает, что программы нет',
      );
    });

    test('вывод команды читается как есть', () async {
      final outcome = await const CommandRunner().run(
        const DiagnosticCommand(
          tool: EvidenceTool.ping,
          label: 'echo',
          executable: 'echo',
          arguments: ['привет'],
        ),
      );

      expect(outcome.source, EvidenceSource.automatic);
      expect(outcome.output, contains('привет'));
    });
  });

  group('Кодировки вывода', () {
    test('русский текст в CP866 читается как кириллица', () {
      expect(decodeConsoleOutput(cp866('Привет')), 'Привет');
    });

    test('русский текст в CP1251 читается как кириллица', () {
      expect(decodeConsoleOutput(cp1251('Привет')), 'Привет');
    });

    test('буквы р–я в CP866 не превращаются в латиницу', () {
      // В коде 866 кириллица лежит в 0x80–0x9F и 0xA0–0xAF, а буквы р–я — в
      // 0xE0–0xEF. Если этот диапазон не разобрать, «пакеты» читается как
      // «пакеâами».
      expect(decodeConsoleOutput(cp866('пакеты')), 'пакеты');
      expect(decodeConsoleOutput(cp866('число байт')), 'число байт');
    });

    test('одиночное слово в CP1251 не путается с CP866', () {
      // «число» обе таблицы читают одинаково правдоподобно: различает их
      // число гласных — «число» слово, а «чшср» нет.
      expect(decodeConsoleOutput(cp1251('число')), 'число');
    });

    test('вывод ping с русской Windows читается целиком', () {
      // Реальный вывод ping.exe из отчёта на Windows.
      final bytes = cp866(
        'Обмен пакетами с hdrezka.tv [104.21.82.106] с 32 байтами данных:\n'
        'Ответ от 104.21.82.106: число байт=32 время=53мс TTL=46\n'
        '\n'
        'Статистика Ping для 104.21.82.106:\n'
        '    Пакетов: отправлено = 4, получено = 4, потеряно = 0\n'
        '    (0% потерь)\n'
        'Приблизительное время приема-передачи в мс:\n'
        '    Минимальное = 46мсек, Максимальное = 53 мсек, Среднее = 49 мсек',
      );

      expect(
        decodeConsoleOutput(bytes),
        'Обмен пакетами с hdrezka.tv [104.21.82.106] с 32 байтами данных:\n'
        'Ответ от 104.21.82.106: число байт=32 время=53мс TTL=46\n'
        '\n'
        'Статистика Ping для 104.21.82.106:\n'
        '    Пакетов: отправлено = 4, получено = 4, потеряно = 0\n'
        '    (0% потерь)\n'
        'Приблизительное время приема-передачи в мс:\n'
        '    Минимальное = 46мсек, Максимальное = 53 мсек, Среднее = 49 мсек',
      );
    });

    test('строка «Статистика Ping» из отчёта читается как есть', () {
      // Байты из отчёта на Windows — как есть, без перекодировки.
      const bytes = [
        0x91, 0xE2, 0xA0, 0xE2, 0xA8, 0xE1, 0xE2, 0xA8, 0xAA, 0xA0, //
        0x20, 0x50, 0x69, 0x6E, 0x67, 0x20,
        0xA4, 0xAB, 0xEF, 0x20,
        0x31, 0x30, 0x34, 0x2E, 0x32, 0x31, 0x2E, 0x38, 0x32, 0x2E, //
        0x31, 0x30, 0x36, 0x3A,
      ];

      expect(
        decodeConsoleOutput(bytes),
        'Статистика Ping для 104.21.82.106:',
      );
    });

    test('вывод nslookup: подписи в UTF-8, сообщение резолвера в CP866', () {
      // Так выглядит вывод nslookup на русской Windows: собственные подписи
      // утилиты — в UTF-8, а сообщение DNS-резолвера — в кодовой странице 866.
      final bytes = [
        ...utf8.encode('Имя:     hdrezka.tv\n'),
        ...cp866('Не заслуживающий доверия ответ:'),
      ];

      expect(
        decodeConsoleOutput(bytes),
        'Имя:     hdrezka.tv\nНе заслуживающий доверия ответ:',
      );
    });

    test('смешанный поток: подписи утилиты и имя из ответа DNS', () {
      // Так выглядит вывод nslookup на русской Windows: подписи утилиты — в
      // однобайтовой кодировке, а кириллическое имя из ответа DNS — в UTF-8.
      final bytes = [...cp1251('Сервер'), 0x20, ...utf8.encode('Привет')];

      expect(decodeConsoleOutput(bytes), 'Сервер Привет');
    });

    test('текст в CP866 не принимается за UTF-8', () {
      // Байты CP866 могут случайно оказаться похожи на UTF-8 — разбор не
      // должен на этом ошибаться.
      final bytes = cp866('Сервер');

      expect(decodeConsoleOutput(bytes), 'Сервер');
    });

    test('латинский вывод не превращается в кириллицу', () {
      final bytes = [
        ...'HTTP/1.1 307 Temporary Redirect'.codeUnits,
      ];

      expect(
        decodeConsoleOutput(bytes),
        'HTTP/1.1 307 Temporary Redirect',
      );
    });

    test('пустой вывод остаётся пустым', () {
      expect(decodeConsoleOutput(const []), '');
    });
  });
}

/// Кодирует текст в кодовую страницу 866 (консоль русской Windows).
///
/// Таблица собрана по спецификации CP866 и живёт отдельно от таблицы в
/// декодере — иначе тест сравнивал бы разбор с самим собой.
List<int> cp866(String text) {
  const upper = 'АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ'; // 0x80–0x9F
  const lowerFirst = 'абвгдежзийклмноп'; // 0xA0–0xAF
  const lowerSecond = 'рстуфхцчшщъыьэюя'; // 0xE0–0xEF

  final bytes = <int>[];
  for (final rune in text.runes) {
    if (rune < 0x80) {
      bytes.add(rune);
      continue;
    }
    final char = String.fromCharCode(rune);
    final upperIndex = upper.indexOf(char);
    if (upperIndex >= 0) {
      bytes.add(0x80 + upperIndex);
      continue;
    }
    final firstIndex = lowerFirst.indexOf(char);
    if (firstIndex >= 0) {
      bytes.add(0xA0 + firstIndex);
      continue;
    }
    final secondIndex = lowerSecond.indexOf(char);
    if (secondIndex >= 0) {
      bytes.add(0xE0 + secondIndex);
      continue;
    }
    throw ArgumentError('В кодовой странице 866 нет символа «$char»');
  }
  return bytes;
}

/// Кодирует текст в кодовую страницу 1251 (системная, ANSI).
List<int> cp1251(String text) {
  const upper = 'АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ'; // 0xC0–0xDF
  const lower = 'абвгдежзийклмнопрстуфхцчшщъыьэюя'; // 0xE0–0xFF

  final bytes = <int>[];
  for (final rune in text.runes) {
    if (rune < 0x80) {
      bytes.add(rune);
      continue;
    }
    final char = String.fromCharCode(rune);
    final upperIndex = upper.indexOf(char);
    if (upperIndex >= 0) {
      bytes.add(0xC0 + upperIndex);
      continue;
    }
    final lowerIndex = lower.indexOf(char);
    if (lowerIndex >= 0) {
      bytes.add(0xE0 + lowerIndex);
      continue;
    }
    throw ArgumentError('В кодовой странице 1251 нет символа «$char»');
  }
  return bytes;
}
