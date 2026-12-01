/// Текст обращения: жалоба в РКН, ЦМУ ССОП, ГРЧЦ и провайдеру.
library;

import '../model/verdict.dart';
import '../model/net_models.dart';
import 'evidence_models.dart';

/// Куда адресуется обращение.
enum ComplaintTarget {
  /// Роскомнадзор — через электронную приёмную или портал «Госуслуги».
  roskomnadzor(
    'Роскомнадзор',
    'rkn.gov.ru/treatments/',
    'pos.gosuslugi.ru',
  ),

  /// ЦМУ ССОП — дежурная служба, администрирующая фильтры ТСПУ.
  cmuSsoP(
    'ЦМУ ССОП',
    'supervising@noc.gov.ru',
    null,
  ),

  /// ГРЧЦ — структура при ФГУП «ГРЧЦ».
  grfc(
    'ГРЧЦ',
    'grfc@grfc.ru',
    null,
  ),

  /// Провайдер связи — у него надо зафиксировать обращение и номер заявки.
  provider(
    'Провайдер связи',
    null,
    null,
  );

  const ComplaintTarget(this.title, this.primaryContact, this.secondaryContact);

  /// Название адресата.
  final String title;

  /// Основной контакт: адрес почты или ссылка на приёмную.
  final String? primaryContact;

  /// Дополнительный контакт или ссылка.
  final String? secondaryContact;

  /// Почтовый адрес адресата, если он указан.
  ///
  /// У Роскомнадзора вместо почты ссылка на приёмную, у провайдера связи
  /// контакта нет вовсе — для них ссылку `mailto:` собрать не из чего.
  String? get emailAddress {
    final contact = primaryContact;
    if (contact == null || !contact.contains('@')) return null;
    return contact;
  }

  /// Готовый текст с контактами адресата.
  String get contactLine {
    final parts = [
      if (primaryContact != null) primaryContact!,
      if (secondaryContact != null) secondaryContact!,
    ];
    return parts.join(', ');
  }
}

/// Данные заявителя — подставляются в текст обращения.
class ApplicantDetails {
  const ApplicantDetails({
    this.fullName = '',
    this.postalAddress = '',
    this.phone = '',
    this.email = '',
    this.providerName = '',
  });

  /// ФИО.
  final String fullName;

  /// Почтовый адрес для ответа.
  final String postalAddress;

  /// Телефон.
  final String phone;

  /// E-mail.
  final String email;

  /// Название оператора связи.
  final String providerName;

  /// true — заполнен хотя бы один контакт.
  bool get hasContact =>
      fullName.trim().isNotEmpty ||
      email.trim().isNotEmpty ||
      phone.trim().isNotEmpty;

  /// Плейсхолдеры для незаполненных полей.
  static const placeholderName = '[ФИО]';
  static const placeholderAddress = '[почтовый адрес]';
  static const placeholderPhone = '[телефон]';
  static const placeholderEmail = '[e-mail]';
  static const placeholderProvider = '[название оператора]';

  /// Значение поля или плейсхолдер.
  String nameOrPlaceholder() =>
      fullName.trim().isEmpty ? placeholderName : fullName.trim();

  String addressOrPlaceholder() =>
      postalAddress.trim().isEmpty ? placeholderAddress : postalAddress.trim();

  String phoneOrPlaceholder() =>
      phone.trim().isEmpty ? placeholderPhone : phone.trim();

  String emailOrPlaceholder() =>
      email.trim().isEmpty ? placeholderEmail : email.trim();

  String providerOrPlaceholder() =>
      providerName.trim().isEmpty ? placeholderProvider : providerName.trim();

  /// Сравнение по значениям.
  ///
  /// Форма заявителя пересобирается при каждом нажатии клавиши: без сравнения
  /// по значениям любая пересборка выглядит как «данные изменились» и поля
  /// заполняются заново, сбивая ввод.
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is ApplicantDetails &&
          fullName == other.fullName &&
          postalAddress == other.postalAddress &&
          phone == other.phone &&
          email == other.email &&
          providerName == other.providerName;

  @override
  int get hashCode =>
      Object.hash(fullName, postalAddress, phone, email, providerName);
}

/// Собирает текст обращения по результату проверки и собранным уликам.
class ComplaintBuilder {
  const ComplaintBuilder();

  /// Текст обращения для [target].
  ///
  /// Формулировки намеренно осторожные: «признаки фильтрации», а не
  /// утверждение о блокировке. Тот, кто разбирается в теме, и так поймёт, а
  /// формулировка «заблокировано» без доказательств ослабляет обращение.
  ///
  /// [unavailableHosts] — домены, которые не открылись при проверке списка.
  /// Технические подробности в тексте относятся только к [result]: улики
  /// собираются для одного домена, а перечень проблемных — для всех.
  String build({
    required SiteCheckResult result,
    required ComplaintTarget target,
    ApplicantDetails applicant = const ApplicantDetails(),
    EvidenceBundle? evidence,
    IpInfo? ipInfo,
    List<UnavailableHost> unavailableHosts = const [],
  }) {
    final verdict = result.verdict;
    final host = result.host;
    final buffer = StringBuffer();

    _writeSubject(buffer, host, target, unavailableHosts);
    _writeGreeting(buffer, applicant, target);
    _writeFacts(buffer, result, verdict, host, unavailableHosts);
    _writeNetwork(buffer, ipInfo, applicant, result.checkedAt);
    _writeEvidence(buffer, evidence);
    _writeAsk(buffer, target, evidence);
    _writeClosing(buffer, applicant);

    return buffer.toString();
  }

  void _writeSubject(
    StringBuffer buffer,
    String host,
    ComplaintTarget target,
    List<UnavailableHost> unavailableHosts,
  ) {
    buffer
      ..writeln('Обращение о признаках фильтрации доступа к интернет-ресурсу')
      ..writeln()
      ..writeln('Адресат: ${target.title}');

    // Ресурсов может быть несколько: в обращении перечисляем все домены,
    // которые не открылись.
    final resources = unavailableHosts.isNotEmpty
        ? unavailableHosts.map((h) => h.host).toList()
        : <String>[host];
    buffer.writeln(
      resources.length > 1
          ? 'Ресурсы: ${resources.join(', ')}'
          : 'Ресурс: ${resources.first}',
    );

    // Контакт адресата нужен в самом тексте: письмо копируют целиком и
    // отправляют, не перечитывая заголовок.
    final contact = target.contactLine;
    if (contact.isNotEmpty) {
      buffer.writeln('Куда отправить: $contact');
    }

    buffer.writeln();
  }

  void _writeGreeting(
    StringBuffer buffer,
    ApplicantDetails applicant,
    ComplaintTarget target,
  ) {
    if (target == ComplaintTarget.provider) {
      buffer.writeln('Уважаемые коллеги!');
      buffer.writeln();
      buffer.writeln(
        'Прошу рассмотреть обращение о признаках фильтрации доступа к '
        'интернет-ресурсу и, при подтверждении, передать его в ЦМУ ССОП.',
      );
      buffer.writeln();
      return;
    }

    buffer.writeln('Уважаемые коллеги!');
    buffer.writeln();
    buffer.writeln(
      'Прошу рассмотреть признаки фильтрации доступа к интернет-ресурсу, '
      'зафиксированные при обращении к домену, и принять меры по снятию '
      'ограничений.',
    );
    buffer.writeln();
  }

  void _writeFacts(
    StringBuffer buffer,
    SiteCheckResult result,
    Verdict? verdict,
    String host,
    List<UnavailableHost> unavailableHosts,
  ) {
    buffer.writeln('1. Описание проблемы');
    buffer.writeln();

    // Доменов с проблемами может быть несколько: технические подробности
    // относятся к основному домену, а перечень — ко всем сразу.
    final others = unavailableHosts
        .where((h) => h.host.toLowerCase() != host.toLowerCase())
        .toList();

    if (others.isNotEmpty) {
      buffer.writeln(
        'При проверке списка интернет-ресурсов зафиксированы признаки '
        'фильтрации доступа к следующим доменам:',
      );
      for (final h in unavailableHosts) {
        buffer.writeln('- ${h.host} — ${h.reason}');
      }
      buffer
        ..writeln()
        ..writeln('Подробные результаты проверки приведены по домену $host.');
    } else if (verdict != null) {
      // Название диагноза не приводим к нижнему регистру: «фильтрация по sni»
      // в официальном письме выглядит небрежно, а «SNI» — это термин.
      buffer.writeln(
        'При обращении к домену $host зафиксированы признаки фильтрации: '
        '${verdict.kind.title}.',
      );
    } else {
      buffer.writeln(
        'При обращении к домену $host зафиксированы признаки фильтрации.',
      );
    }

    final system = result.systemAddresses;
    final reference = result.referenceAddresses;
    if (system.isNotEmpty || reference.isNotEmpty) {
      buffer.writeln();
      buffer.writeln('Ответы DNS:');
      if (system.isNotEmpty) {
        buffer.writeln('- Системный резолвер (как у пользователя): '
            '${system.join(', ')}');
      }
      if (reference.isNotEmpty) {
        buffer
            .writeln('- Публичный резолвер (эталон): ${reference.join(', ')}');
      }
    }

    final tls = result.tlsResults.where((t) => !t.success).toList();
    if (tls.isNotEmpty) {
      buffer.writeln();
      buffer.writeln('Результаты TLS-рукопожатия:');
      for (final t in tls) {
        final mode = switch (t.sniMode) {
          SniMode.real => 'с настоящим именем домена',
          SniMode.random => 'со случайным именем',
          SniMode.none => 'без имени (в ClientHello SNI отсутствует)',
        };
        buffer.writeln(
          '- Рукопожатие $mode: '
          '${t.error ?? t.errorKind?.name ?? 'не завершено'}',
        );
      }
    }

    final http = result.httpResult;
    if (http != null) {
      buffer.writeln();
      final status = http.statusCode != null
          ? 'HTTP ${http.statusCode}'
          : 'ответа не получено';
      final marker = http.blockPageMarker != null
          ? ', вместо страницы отдана ${http.blockPageMarker}'
          : '';
      buffer.writeln(
        'HTTP-запрос к https://$host/: $status'
        '${http.error != null ? ' (${http.error})' : ''}$marker.',
      );
    }

    buffer
      ..writeln()
      ..writeln('Контрольные проверки выполнялись одновременно: '
          'доступность контрольных доменов и отсутствие проблем с сетью.');
    buffer.writeln();
  }

  void _writeNetwork(
    StringBuffer buffer,
    IpInfo? ipInfo,
    ApplicantDetails applicant,
    DateTime checkedAt,
  ) {
    buffer.writeln('2. Сведения об абоненте и подключении');
    buffer.writeln();
    buffer
      ..writeln('- ФИО: ${applicant.nameOrPlaceholder()}')
      ..writeln('- Почтовый адрес для ответа: '
          '${applicant.addressOrPlaceholder()}')
      ..writeln('- Телефон: ${applicant.phoneOrPlaceholder()}')
      ..writeln('- E-mail: ${applicant.emailOrPlaceholder()}')
      ..writeln('- Оператор связи: ${applicant.providerOrPlaceholder()}');

    if (ipInfo != null && ipInfo.isOk) {
      buffer
        ..writeln('- Внешний IP-адрес: ${ipInfo.ip}')
        ..writeln('- Оператор по данным внешнего сервиса: '
            '${ipInfo.operator ?? '—'}')
        ..writeln('- Автономная система: ${ipInfo.asn ?? '—'}');
      if (ipInfo.country != null || ipInfo.city != null) {
        final place =
            [ipInfo.city, ipInfo.country].whereType<String>().join(', ');
        if (place.isNotEmpty) buffer.writeln('- Направление запроса: $place');
      }
    } else {
      buffer.writeln(
        '- Внешний IP-адрес не собирался: эти данные можно приложить '
        'дополнительно при необходимости.',
      );
    }

    buffer
      ..writeln()
      ..writeln('Проверка выполнена: ${checkedAt.toIso8601String()}');
    buffer.writeln();
  }

  void _writeEvidence(StringBuffer buffer, EvidenceBundle? evidence) {
    if (evidence == null || !evidence.hasUsableOutput) {
      buffer
        ..writeln('3. Приложения')
        ..writeln()
        ..writeln(
          'К обращению прилагается технический отчёт с результатами проверок.',
        )
        ..writeln();
      return;
    }

    final facts = _AttachmentFacts(evidence);

    buffer
      ..writeln('3. Результаты технических проверок')
      ..writeln();

    // На Android замеры снимает само приложение: системных утилит там нет.
    // Адресату это надо сказать прямо — иначе он будет ждать вывод ping и
    // трассировки, которого не существует.
    if (facts.hasProbes) {
      buffer
        ..writeln('Замеры выполнены самим приложением: системных '
            'диагностических утилит на устройстве нет.')
        ..writeln();
      if (!facts.hasTraceroute) {
        buffer
          ..writeln('Трассировка маршрута не выполнялась: она требует '
              'управления TTL в сыром сокете, что на телефоне возможно только '
              'с правами root.')
          ..writeln();
      }
    }

    for (final tool in EvidenceTool.values) {
      final items = evidence.byTool(tool);
      final usable = items.where((i) => i.outcome.isUsable).toList();
      if (usable.isEmpty) continue;

      buffer.writeln('--- ${tool.title} ---');
      for (final item in usable) {
        buffer
          ..writeln('${item.task.sourceTitle}: ${item.sourceLine}')
          ..writeln(item.label)
          ..writeln(item.outcome.output);
        // Примечание к пробе объясняет адресату, чем именно мерили: у
        // команды это подсказка пользователю, а в письме она лишняя.
        if (item.task is AppProbe && item.note != null) {
          buffer.writeln('Примечание: ${item.note}');
        }
        buffer.writeln();
      }
    }

    final attachments = <String>[
      'отчёт о проверке',
      'скриншот ошибки в браузере',
      if (facts.routeLine != null) facts.routeLine!,
      if (facts.probeLine != null) facts.probeLine!,
    ];
    buffer
      ..writeln('Приложения: ${attachments.join(', ')}.')
      ..writeln();
  }

  void _writeAsk(
    StringBuffer buffer,
    ComplaintTarget target,
    EvidenceBundle? evidence,
  ) {
    buffer.writeln('4. Просьба');
    buffer.writeln();

    switch (target) {
      case ComplaintTarget.roskomnadzor:
        buffer.writeln(
          'Прошу проверить, включён ли домен в реестр запрещённых '
          'интернет-ресурсов, и, если домен в реестре не значится, '
          'проверить наличие признаков фильтрации на стороне оператора '
          'связи.',
        );
      case ComplaintTarget.cmuSsoP:
        buffer.writeln(
          'Прошу проверить наличие признаков фильтрации доступа к указанному '
          'домену на оборудовании ТСПУ и, при подтверждении, принять меры по '
          'снятию ограничений.',
        );
      case ComplaintTarget.grfc:
        buffer.writeln(
          'Прошу проверить наличие признаков фильтрации доступа к указанному '
          'домену и, при подтверждении, принять меры по снятию ограничений.',
        );
      case ComplaintTarget.provider:
        buffer.writeln(
          'Прошу проверить наличие признаков фильтрации доступа к указанному '
          'домену и передать обращение в ЦМУ ССОП по внутренним каналам. '
          'Прошу сообщить номер заявки.',
        );
    }

    // Список приложений должен соответствовать тому, что действительно
    // собрано: на Android вывода ping и трассировки не будет, и обещать его
    // в письме нельзя.
    final facts = _AttachmentFacts(evidence);

    buffer
      ..writeln()
      ..writeln('Приложения:')
      ..writeln('- отчёт о результатах проверки;')
      ..writeln('- скриншот ошибки при обращении к ресурсу в браузере;');
    if (facts.routeLine != null) {
      buffer.writeln('- ${facts.routeLine};');
    }
    if (facts.probeLine != null) {
      buffer.writeln('- ${facts.probeLine};');
    }
    buffer
      ..writeln('- результаты проверки DNS и TLS.')
      ..writeln();
  }

  void _writeClosing(StringBuffer buffer, ApplicantDetails applicant) {
    buffer
      ..writeln('С уважением,')
      ..writeln(applicant.nameOrPlaceholder());
  }
}

/// Что можно честно назвать в списке приложений.
///
/// На Android системных утилит нет, поэтому вывода `ping` и трассировки не
/// будет: обещать в письме файл, которого не существует, — значит сразу
/// получить вопрос «а где он?».
class _AttachmentFacts {
  factory _AttachmentFacts(EvidenceBundle? evidence) {
    final items = evidence?.items ?? const <EvidenceItem>[];
    return _AttachmentFacts._(
      hasPing: items.any(
        (i) => i.tool == EvidenceTool.ping && i.outcome.isUsable,
      ),
      hasTraceroute: items.any(
        (i) => i.tool == EvidenceTool.traceroute && i.outcome.isUsable,
      ),
      hasProbes: items.any((i) => i.task is AppProbe),
    );
  }

  const _AttachmentFacts._({
    required this.hasPing,
    required this.hasTraceroute,
    required this.hasProbes,
  });

  /// Есть ли вывод ping.
  final bool hasPing;

  /// Есть ли вывод трассировки.
  final bool hasTraceroute;

  /// Собраны ли замеры самим приложением.
  final bool hasProbes;

  /// Строка про маршрутные утилиты — только если их вывод действительно есть.
  String? get routeLine {
    if (hasPing && hasTraceroute) return 'вывод ping и трассировки маршрута';
    if (hasPing) return 'вывод ping';
    if (hasTraceroute) return 'вывод трассировки маршрута';
    return null;
  }

  /// Строка про собственные замеры приложения.
  String? get probeLine => hasProbes
      ? 'результаты замеров, выполненных приложением (DNS, TCP, TLS, HTTP)'
      : null;
}
