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
    command: DiagnosticCommand(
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

    test('на Android предупреждают, что утилит нет', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.android,
      ).forHost('example.org');

      for (final command in commands) {
        expect(command.note, isNotNull,
            reason: '${command.tool}: на Android утилит нет');
      }
    });

    test('при известном адресе из эталона добавляется запрос по адресу', () {
      final commands = const EvidenceCommandBuilder(
        platform: HostPlatform.windows,
      ).forHost('example.org', referenceAddress: '93.184.216.34');

      final viaAddress = commands.firstWhere(
        (c) => c.commandLine.contains('--resolve'),
      );
      expect(viaAddress.commandLine, contains('example.org:443:93.184.216.34'));
      expect(viaAddress.tool, EvidenceTool.curl);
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

      for (final tool in EvidenceTool.values) {
        expect(commands.any((c) => c.tool == tool), isTrue,
            reason: 'нет команды для ${tool.id}');
      }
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
          buildItem(tool: EvidenceTool.curl, output: 'b'),
        ],
      );

      expect(bundle.byTool(EvidenceTool.ping).length, 1);
      expect(bundle.byTool(EvidenceTool.curl).length, 1);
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
      // «Привет» в кодовой странице 866 (консоль русской Windows).
      const bytes = [0x8F, 0xB0, 0xA8, 0xA2, 0xA5, 0xB2];

      expect(decodeConsoleOutput(bytes), 'Привет');
    });

    test('русский текст в CP1251 читается как кириллица', () {
      // «Привет» в кодовой странице 1251 (системная, ANSI).
      const bytes = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];

      expect(decodeConsoleOutput(bytes), 'Привет');
    });

    test('смешанный поток: подписи утилиты и имя из ответа DNS', () {
      // Так выглядит вывод nslookup на русской Windows: подписи утилиты — в
      // однобайтовой кодировке, а кириллическое имя из ответа DNS — в UTF-8.
      const server = [0xD1, 0xE5, 0xF0, 0xE2, 0xE5, 0xF0]; // «Сервер»
      final hello = utf8.encode('Привет');
      final bytes = [...server, 0x20, ...hello];

      expect(decodeConsoleOutput(bytes), 'Сервер Привет');
    });

    test('текст в CP866 не принимается за UTF-8', () {
      // Байты CP866 могут случайно оказаться похожи на UTF-8 — разбор не
      // должен на этом ошибаться.
      const bytes = [0x91, 0xA5, 0xB0, 0xA2, 0xA5, 0xB0]; // «Сервер»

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
