/// Строки интерфейса: русский и английский.
library;

import 'package:flutter/widgets.dart';

/// Набор строк для текущей локали.
class AppStrings {
  const AppStrings(this.locale);

  final Locale locale;

  bool get isRu => locale.languageCode == 'ru';

  /// Строки для ближайшего [StringsScope] в дереве виджетов.
  static AppStrings of(BuildContext context) => StringsScope.of(context);

  // ── Общее ───────────────────────────────────────────────────────────────
  String get appTitle => 'DPI Checker';
  String get tagline => isRu
      ? 'Проверка доступности сайта, DNS и блокировок'
      : 'Site availability, DNS and blocking diagnostics';
  String get checking => isRu ? 'Проверяем…' : 'Checking…';
  String get retry => isRu ? 'Проверить снова' : 'Check again';
  String get copyReport => isRu ? 'Скопировать отчёт' : 'Copy report';
  String get copied => isRu ? 'Скопировано' : 'Copied';
  String get invalidInput =>
      isRu ? 'Не удалось разобрать адрес' : 'Could not parse the address';

  // ── Этапы ───────────────────────────────────────────────────────────────
  String get stagesTitle => isRu ? 'Этапы проверки' : 'Check stages';
  String get stageDns => 'DNS';
  String get stageTcp => 'TCP';
  String get stageTls => 'TLS';
  String get stageHttp => 'HTTP';

  // ── Вердикт ─────────────────────────────────────────────────────────────
  String get verdictTitle => isRu ? 'Диагноз' : 'Diagnosis';
  String get confidence => isRu ? 'Уверенность' : 'Confidence';
  String get findingsTitle => isRu ? 'Что обнаружено' : 'Findings';
  String get noFindings =>
      isRu ? 'Ничего подозрительного не найдено' : 'Nothing suspicious found';
  String get evidence => isRu ? 'Доказательства' : 'Evidence';
  String get recommendations => isRu ? 'Что делать' : 'What to do';

  // ── Настройки ───────────────────────────────────────────────────────────
  String get settingsTitle => isRu ? 'Настройки' : 'Settings';
  String get resourceLists => isRu ? 'Списки ресурсов' : 'Resource lists';
  String get targetsLabel => isRu ? 'Проверяемые домены' : 'Targets';
  String get controlLabel => isRu ? 'Контрольные домены' : 'Control domains';
  String get onePerLineHint =>
      isRu ? 'По одному домену в строке' : 'One domain per line';
  String get editLists => isRu ? 'Настроить списки' : 'Edit lists';
  String get addHost => isRu ? 'Добавить домен' : 'Add domain';
  String get removeHost => isRu ? 'Удалить домен' : 'Remove domain';
  String get listEditorHint => isRu
      ? 'Свои домены добавляйте сюда: отдельного поля ввода нет, проверяются '
          'только домены из этого списка.'
      : 'Add your own domains here: there is no separate input field, only '
          'the domains from this list are checked.';
  String get bypassAdviceNote => isRu
      ? 'Советы по обходу блокировки задаются конфигом сборки и здесь не меняются.'
      : 'Bypass advice is set by the build config and cannot be changed here.';
  String get save => isRu ? 'Сохранить' : 'Save';
  String get cancel => isRu ? 'Отмена' : 'Cancel';

  // ── Пакетная проверка ───────────────────────────────────────────────────
  String get checkList => isRu ? 'Проверить список' : 'Check list';
  String get checkingList => isRu ? 'Проверяем список…' : 'Checking list…';
  String get batchTitle => isRu ? 'Сводка по списку' : 'List summary';
  String get batchAvailable => isRu ? 'доступно' : 'available';
  String get batchBlocked => isRu ? 'заблокировано' : 'blocked';
  String get batchDegraded => isRu ? 'неясно' : 'unclear';
  String get batchDown => isRu ? 'не отвечает' : 'no response';
  String get batchControlGroup => isRu ? 'Контрольная группа' : 'Control group';
  String get batchProgress => isRu ? 'Проверено' : 'Checked';
  String get batchCooldown =>
      isRu ? 'Следующая проверка через' : 'Next check in';
  String get batchSelectHint => isRu
      ? 'Нажмите на домен в списке — откроются подробности проверки и сбор '
          'улик по нему.'
      : 'Tap a domain in the list to see the details and collect evidence '
          'for it.';

  /// Строка о контрольной группе: работает сеть или нет.
  String batchControl(int available, int total, bool networkWorks) {
    if (isRu) {
      return networkWorks
          ? 'Контрольная группа: $available из $total доступны — сеть работает'
          : 'Контрольная группа: $available из $total доступны — сеть не '
              'работает, выводы недостоверны';
    }
    return networkWorks
        ? 'Control group: $available of $total available — the network works'
        : 'Control group: $available of $total available — the network does '
            'not work, the results are unreliable';
  }

  // ── Доказательства для провайдера ───────────────────────────────────────
  String get evidenceTitle =>
      isRu ? 'Данные для провайдера' : 'Data for the provider';

  /// Подсказка над кнопкой сбора.
  ///
  /// [usesSystemUtilities] — есть ли в системе утилиты для сбора улик. На
  /// Android их нет, поэтому замеры делает само приложение, и текст должен
  /// говорить об этом прямо: обещать вывод `ping` и `traceroute` там нечем.
  String evidenceHint({required bool usesSystemUtilities}) {
    if (usesSystemUtilities) {
      return isRu
          ? 'Собираются фактические выводы системных утилит (ping, traceroute, '
              'curl) и готовится текст обращения. Команды выполняются от вашего '
              'имени — их вывод попадёт в отчёт.'
          : 'Runs the actual system utilities (ping, traceroute, curl) and '
              'prepares the complaint text. The commands run under your account '
              'and their output goes into the report.';
    }
    return isRu
        ? 'Замеры делает само приложение: DNS, TCP, TLS с настоящим и '
            'нейтральным именем, HTTP. Системных утилит на этом устройстве '
            'нет, поэтому вместо ping измеряется задержка TCP-соединения, а '
            'трассировка маршрута не выполняется — она требует прав root. '
            'Вывод попадёт в отчёт.'
        : 'The app measures everything itself: DNS, TCP, TLS with a real and a '
            'neutral name, HTTP. This device has no system utilities, so '
            'TCP-connection latency replaces ping and route tracing is not '
            'performed — it requires root. The output goes into the report.';
  }

  /// Пусто: улик нет.
  String evidenceNothing({required bool usesSystemUtilities}) {
    if (usesSystemUtilities) {
      return isRu
          ? 'Улик пока нет: выполните команды вручную и вставьте вывод.'
          : 'No evidence yet: run the commands manually and paste the output.';
    }
    return isRu
        ? 'Улик пока нет: проверьте домен ещё раз и соберите данные заново.'
        : 'No evidence yet: check the domain again and collect the data once '
            'more.';
  }

  String get evidenceCollect => isRu ? 'Собрать улики' : 'Collect evidence';
  String get evidenceCollecting =>
      isRu ? 'Собираем улики…' : 'Collecting evidence…';
  String get evidenceHost => isRu ? 'Домен для улик' : 'Domain for evidence';
  String get evidenceOneHost => isRu
      ? 'Технические улики снимаются по одному домену — по выбранному. '
          'В обращении перечисляются все недоступные домены.'
      : 'Technical evidence is collected for a single domain — the selected '
          'one. The complaint lists all unavailable domains.';
  String get unavailableHosts =>
      isRu ? 'Недоступные домены' : 'Unavailable domains';
  String get unavailableHostsEmpty => isRu
      ? 'Все домены из списка открылись.'
      : 'All domains from the list were available.';
  String get evidenceApplicant => isRu ? 'Ваши данные' : 'Your details';
  String get evidenceFieldName => isRu ? 'ФИО' : 'Full name';
  String get evidenceFieldAddress =>
      isRu ? 'Почтовый адрес для ответа' : 'Postal address for the reply';
  String get evidenceFieldPhone => isRu ? 'Телефон' : 'Phone';
  String get evidenceFieldEmail => isRu ? 'E-mail' : 'E-mail';
  String get evidenceFieldProvider =>
      isRu ? 'Название оператора связи' : 'Internet provider';
  String get evidenceIp => isRu ? 'Внешний адрес' : 'External address';
  String get evidenceIpHint => isRu
      ? 'Внешний IP, оператор и ASN — по кнопке. Сторонний сервис увидит ваш '
          'адрес, поэтому без вашего нажатия ничего не отправляется.'
      : 'External IP, provider and ASN — press the button. A third-party '
          'service will see your address, so nothing is sent without your '
          'click.';
  String get evidenceIpButton =>
      isRu ? 'Определить внешний адрес' : 'Detect external address';
  String get evidenceComplaint => isRu ? 'Текст обращения' : 'Complaint text';
  String get evidenceComplaintEmpty => isRu
      ? 'Сначала проверьте сайт — текст появится здесь.'
      : 'Check the site first — the text will appear here.';
  String get evidenceMailLink => isRu ? 'Ссылка для почты' : 'Mail link';
  String get evidenceExport => isRu ? 'Выгрузить отчёт' : 'Export report';
  String get evidenceSaved => isRu ? 'Сохранено' : 'Saved';
  String get copy => isRu ? 'Копировать' : 'Copy';

  String get resetToDefaults =>
      isRu ? 'Сбросить к значениям сборки' : 'Reset to build defaults';

  /// Склонение существительного по числу: 1 домен, 2 домена, 5 доменов.
  String plural(int count, String one, String few, String many) {
    if (!isRu) return count == 1 ? one : many;
    final mod100 = count % 100;
    if (mod100 >= 11 && mod100 <= 14) return many;
    final mod10 = count % 10;
    if (mod10 == 1) return one;
    if (mod10 >= 2 && mod10 <= 4) return few;
    return many;
  }

  // ── DNS ─────────────────────────────────────────────────────────────────
  String get dnsTitle => isRu ? 'DNS-ответы' : 'DNS answers';
  String get dnsColumnServer => isRu ? 'Резолвер' : 'Resolver';
  String get dnsColumnResult => isRu ? 'Ответ' : 'Answer';
  String get dnsColumnTtl => 'TTL';
  String get dnsColumnTime => isRu ? 'Время' : 'Time';
  String get dnsNoAnswers => isRu ? 'нет адресов' : 'no addresses';
  String get dnsSystemResolver => isRu ? 'Системный DNS' : 'System DNS';
  String get dnsReference => isRu ? 'Эталон (DoH)' : 'Reference (DoH)';

  // ── TLS / HTTP ──────────────────────────────────────────────────────────
  String get tlsTitle => isRu ? 'TLS-сертификат' : 'TLS certificate';
  String get tlsIssuer => 'Issuer';
  String get tlsSubject => 'Subject';
  String get tlsValid => isRu ? 'Действителен' : 'Valid';
  String get tlsHandshake => isRu ? 'Рукопожатие' : 'Handshake';
  String get tlsProbes => isRu ? 'Пробы SNI' : 'SNI probes';
  String get httpTitle => isRu ? 'HTTP-ответ' : 'HTTP response';
  String get httpStatus => isRu ? 'Код ответа' : 'Status';
  String get httpRedirects => isRu ? 'Редиректы' : 'Redirects';
  String get httpTime => isRu ? 'Ответ за' : 'Response time';
  String get httpBlockPage => isRu ? 'Страница-заглушка' : 'Block page';

  String get sniReal => isRu ? 'настоящее имя' : 'real name';
  String get sniRandom => isRu ? 'случайное имя' : 'random name';
  String get sniNone => isRu ? 'без SNI' : 'no SNI';

  /// Название вида блокировки.
  String blockKind(String code) {
    switch (code) {
      case 'dns_hijacked':
        return isRu ? 'Подмена DNS' : 'DNS hijacking';
      case 'dns_blocked':
        return isRu ? 'Блокировка DNS' : 'DNS blocking';
      case 'ip_blocked':
        return isRu ? 'Блокировка по IP' : 'IP blocking';
      case 'sni_blocked':
        return isRu ? 'Фильтрация по SNI' : 'SNI filtering';
      case 'rst_injected':
        return isRu ? 'Инъекция RST' : 'RST injection';
      case 'block_page':
        return isRu ? 'Страница-заглушка' : 'Block page';
      case 'mitm':
        return isRu ? 'Перехват TLS' : 'TLS interception';
      case 'tls_reset':
        return isRu ? 'Сброс TLS' : 'TLS reset';
      case 'inconclusive':
        return isRu ? 'Не удалось определить' : 'Could not determine';
      case 'unknown':
        return isRu ? 'Не определено' : 'Undetermined';
      default:
        return isRu ? 'Доступен' : 'Available';
    }
  }
}

/// Прокидывает строки в дерево виджетов.
class StringsScope extends InheritedWidget {
  const StringsScope({required this.strings, required super.child, super.key});

  final AppStrings strings;

  static AppStrings of(BuildContext context) {
    final scope = context.dependOnInheritedWidgetOfExactType<StringsScope>();
    assert(scope != null, 'StringsScope не найден в дереве виджетов');
    return scope!.strings;
  }

  @override
  bool updateShouldNotify(StringsScope oldWidget) =>
      oldWidget.strings.locale != strings.locale;
}
