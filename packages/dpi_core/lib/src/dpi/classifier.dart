/// Классификация наблюдений в вердикт: что именно мешает доступу.
library;

import '../model/dns_models.dart';
import '../model/net_models.dart';
import '../model/verdict.dart';

/// Совет с пометкой, является ли он способом обойти блокировку.
///
/// Обходные советы (фрагментация TLS, ECH, VPN, смена DNS) по умолчанию не
/// показываются: передавать пользователям способы обхода для техподдержки
/// небезопасно. Диагностические советы — обращение к оператору, проверка
/// роутера, приложение отчёта — остаются всегда.
class Advice {
  const Advice(this.text, {this.bypass = false});

  final String text;

  /// true — совет о том, как обойти блокировку.
  final bool bypass;
}

/// Классификатор: наблюдения → вердикт.
class DpiClassifier {
  const DpiClassifier({
    this.recommendationsEnabled = true,
    this.includeBypassAdvice = false,
  });

  /// Показывать ли рекомендации вообще.
  final bool recommendationsEnabled;

  /// Показывать ли советы о способах обхода блокировки.
  final bool includeBypassAdvice;

  /// Удостоверяющие центры, которыми в РФ подписывают перехваченный трафик.
  static const _mitmIssuers = <String>[
    'Russian Trusted',
    'Ростелеком',
    'ТТК',
    'Ministry of Emergency',
    'Госуслуги',
    'Удостоверяющий центр',
    'РКН',
  ];

  /// Строит вердикт по результатам проверки.
  Verdict classify({
    required List<DnsAnomaly> dnsAnomalies,
    required List<String> systemAddresses,
    required List<String> referenceAddresses,
    required List<TcpResult> tcpResults,
    required List<TlsResult> tlsResults,
    HttpResult? httpResult,
    bool? controlReachable,
    bool? controlResolved,
    bool localResolutionFailed = false,
    bool usedReferenceAddresses = false,
    String host = '',
    String controlHost = 'example.com',
  }) {
    final findings = <Finding>[];

    // 1. DNS: домен не резолвится, а по эталону — резолвится.
    final blockedAnomaly =
        dnsAnomalies.where((a) => a.kind == DnsAnomalyKind.blocked).firstOrNull;
    final sinkholeAnomaly = dnsAnomalies
        .where((a) => a.kind == DnsAnomalyKind.sinkhole)
        .firstOrNull;
    final localNxAnomaly = dnsAnomalies
        .where((a) => a.kind == DnsAnomalyKind.localNxDomain)
        .firstOrNull;
    final referenceDown = dnsAnomalies
        .where((a) => a.kind == DnsAnomalyKind.referenceUnavailable)
        .firstOrNull;
    final serverErrorAnomaly = dnsAnomalies
        .where((a) => a.kind == DnsAnomalyKind.serverError)
        .firstOrNull;

    if (blockedAnomaly != null) {
      findings.add(
        Finding(
          kind: BlockKind.dnsBlocked,
          title: 'Домен заблокирован на уровне DNS',
          detail: blockedAnomaly.detail,
          evidence: blockedAnomaly.evidence,
          confidence: blockedAnomaly.confidence,
          severity: FindingSeverity.critical,
        ),
      );
    }
    if (sinkholeAnomaly != null) {
      findings.add(
        Finding(
          kind: BlockKind.dnsHijacked,
          title: 'DNS-ответ подменён заглушкой',
          detail: sinkholeAnomaly.detail,
          evidence: sinkholeAnomaly.evidence,
          confidence: sinkholeAnomaly.confidence,
          severity: FindingSeverity.critical,
        ),
      );
    }

    // Локальный резолвер сказал «домена нет». Само по себе это ничего не
    // доказывает: домен может просто не существовать. Доказательством
    // блокировки служит только то, что контрольный домен при этом резолвится.
    if (localNxAnomaly != null && blockedAnomaly == null) {
      final controlOk = controlResolved ?? false;
      findings.add(
        Finding(
          kind: controlOk ? BlockKind.dnsBlocked : BlockKind.inconclusive,
          title: controlOk
              ? 'Домен не резолвится, хотя контрольный — резолвится'
              : 'Локальный DNS не находит домен',
          detail: controlOk
              ? 'Ваш DNS отвечает «NXDOMAIN» на «$host», а контрольный домен '
                  '$controlHost резолвится. Значит, имя блокируют на уровне DNS.'
              : 'Резолвер не находит «$host». Проверить, заблокирован ли домен, '
                  'не удалось: нет ни эталонного ответа, ни работающего '
                  'контрольного домена.',
          evidence: [
            ...localNxAnomaly.evidence,
            'Контрольный домен $controlHost: '
                '${controlOk ? 'резолвится' : 'не резолвится'}',
          ],
          confidence: controlOk ? 0.8 : 0.4,
          severity:
              controlOk ? FindingSeverity.critical : FindingSeverity.warning,
        ),
      );
    }

    // Резолвер не ответил вовсе. Дальше всё решает контрольный домен:
    //
    // * контрольный домен резолвится — значит, DNS работает, и отказ именно
    //   на этом имени (NXDOMAIN от провайдера). Это блокировка на уровне DNS;
    // * контрольный домен тоже не резолвится — сломан весь DNS, и говорить о
    //   блокировке сайта нельзя.
    //
    // Отдельно отмечу, что системный резолвер не различает NXDOMAIN и сетевую
    // ошибку (Android отдаёт для обоих одно и то же сообщение), поэтому
    // уверенность здесь ниже, чем у эталонного сравнения.
    if (localResolutionFailed && controlResolved == true) {
      findings.add(
        Finding(
          kind: BlockKind.dnsBlocked,
          title: 'Ваш DNS не отдаёт адрес для этого домена',
          detail: 'Системный резолвер не нашёл «$host», хотя контрольный домен '
              '$controlHost через него же резолвится. Значит, имя не отдаёт '
              'именно ваш DNS — как правило, провайдер отвечает «NXDOMAIN» на '
              'заблокированные домены.',
          evidence: [
            'Контрольный домен $controlHost: резолвится',
            if (referenceAddresses.isNotEmpty)
              'Эталон отдал адреса: ${referenceAddresses.join(', ')}',
            if (serverErrorAnomaly != null && serverErrorAnomaly.detail != null)
              'Ответ системного резолвера: ${serverErrorAnomaly.detail}',
          ],
          confidence: 0.75,
          severity: FindingSeverity.critical,
        ),
      );
    }

    if (localResolutionFailed && controlResolved == false) {
      findings.add(
        Finding(
          kind: BlockKind.inconclusive,
          title: 'Локальный DNS не отвечает',
          detail: 'Резолвер не ответил даже на контрольный домен $controlHost. '
              '${usedReferenceAddresses ? "Проверка шла по адресам эталонного резолвера. " : ""}'
              'Это не блокировка проверяемого сайта, а проблема с DNS: '
              'недоступный или сломанный резолвер, Private DNS (DoT) на '
              'заблокированный сервер, VPN без собственного DNS.',
          evidence: [
            'Контрольный домен $controlHost: не резолвится',
            if (serverErrorAnomaly != null && serverErrorAnomaly.detail != null)
              'Ошибка резолвера: ${serverErrorAnomaly.detail}',
          ],
          confidence: 0.85,
          severity: FindingSeverity.warning,
        ),
      );
    }

    // Эталон недоступен: сравнить не с чем. Это не блокировка домена.
    if (referenceDown != null) {
      findings.add(
        Finding(
          kind: BlockKind.inconclusive,
          title: 'Эталонный резолвер недоступен',
          detail: referenceDown.detail,
          evidence: referenceDown.evidence,
          confidence: 0.3,
          severity: FindingSeverity.info,
        ),
      );
    }

    for (final anomaly in dnsAnomalies) {
      if (anomaly.kind == DnsAnomalyKind.blocked ||
          anomaly.kind == DnsAnomalyKind.sinkhole ||
          anomaly.kind == DnsAnomalyKind.localNxDomain ||
          anomaly.kind == DnsAnomalyKind.referenceUnavailable) {
        continue;
      }
      // Слабые признаки (расхождение адресов, TTL, CNAME) показываем как
      // заметки: у CDN такие различия — обычное дело, и вердикт по ним
      // менять нельзя.
      final weak = anomaly.kind == DnsAnomalyKind.ttlMismatch ||
          anomaly.kind == DnsAnomalyKind.partialAnswer ||
          anomaly.kind == DnsAnomalyKind.addressMismatch ||
          anomaly.kind == DnsAnomalyKind.cnameSubstitution;
      findings.add(
        Finding(
          kind: weak
              ? BlockKind.none
              : (anomaly.kind == DnsAnomalyKind.serverError
                  ? BlockKind.inconclusive
                  : BlockKind.dnsHijacked),
          title: anomaly.title,
          detail: anomaly.detail,
          evidence: anomaly.evidence,
          confidence: anomaly.confidence,
          severity: weak || anomaly.kind == DnsAnomalyKind.serverError
              ? FindingSeverity.info
              : FindingSeverity.warning,
        ),
      );
    }

    // 2. TCP: соединение не устанавливается.
    final tcpConnected = tcpResults.where((r) => r.isConnected).toList();
    final tcpFailed = tcpResults.where((r) => !r.isConnected).toList();
    final anyTimeout = tcpFailed.any((r) => r.outcome == TcpOutcome.timeout);
    final anyRefused = tcpFailed.any((r) => r.outcome == TcpOutcome.refused);

    // 3. TLS: дифференциальные пробы.
    final realTls = tlsResults.where((r) => r.sniMode == SniMode.real).toList();
    final randomTls =
        tlsResults.where((r) => r.sniMode == SniMode.random).toList();
    final noneTls = tlsResults.where((r) => r.sniMode == SniMode.none).toList();

    final realOk = realTls.any((r) => r.success);
    final randomOk = randomTls.any((r) => r.success);
    final noneOk = noneTls.any((r) => r.success);

    if (!realOk && realTls.isNotEmpty) {
      final realError = realTls.first;
      final bypassedByName = randomOk || noneOk;

      if (bypassedByName) {
        findings.add(
          Finding(
            kind: BlockKind.sniBlocked,
            title: 'Фильтрация по имени домена (SNI)',
            detail:
                'Соединение устанавливается, но TLS с настоящим именем «$host» '
                'срывается, а с другим именем — проходит. Значит, фильтруют по имени.',
            evidence: [
              'SNI = настоящий домен: ${_tlsDesc(realError)}',
              if (randomOk) 'SNI = случайный домен: рукопожатие прошло',
              if (noneOk) 'Без SNI: сервер ответил на ClientHello без имени',
              'TCP до ${tcpResults.map((r) => r.host).join(', ')}: соединение установлено',
            ],
            confidence: 0.85,
            severity: FindingSeverity.critical,
          ),
        );
      } else if (realError.errorKind == TlsErrorKind.connectionReset) {
        findings.add(
          Finding(
            kind: BlockKind.rstInjected,
            title: 'Инъекция TCP RST при TLS-рукопожатии',
            detail:
                'Соединение устанавливается, затем его сбрасывают — типичный '
                'признак RST-инъекции на стороне оператора.',
            evidence: [
              'SNI = настоящий домен: ${_tlsDesc(realError)}',
              if (randomOk) 'SNI = случайный домен: рукопожатие прошло',
              if (noneOk) 'Без SNI: сервер ответил на ClientHello без имени',
            ],
            confidence: 0.6,
            severity: FindingSeverity.critical,
          ),
        );
      } else if (realError.errorKind == TlsErrorKind.timeout) {
        findings.add(
          Finding(
            kind: BlockKind.tlsReset,
            title: 'TLS-рукопожатие не завершается',
            detail: 'Соединение установлено, но рукопожатие зависает — '
                'типично для «тихого» сброса на стороне фильтра.',
            evidence: ['SNI = настоящий домен: ${_tlsDesc(realError)}'],
            confidence: 0.5,
            severity: FindingSeverity.warning,
          ),
        );
      } else {
        findings.add(
          Finding(
            kind: BlockKind.unknown,
            title: 'TLS-рукопожатие не удалось',
            detail: 'Причина не определена однозначно.',
            evidence: ['SNI = настоящий домен: ${_tlsDesc(realError)}'],
            confidence: 0.3,
            severity: FindingSeverity.warning,
          ),
        );
      }
    }

    // 4. TCP не устанавливается вовсе, а контрольный сайт доступен.
    if (tcpResults.isNotEmpty && !tcpConnected.isNotEmpty) {
      final control = controlReachable ?? false;
      if (anyTimeout && control) {
        findings.add(
          Finding(
            kind: BlockKind.ipBlocked,
            title: 'Соединение не устанавливается: похоже на блокировку по IP',
            detail:
                'Контрольный сайт при этом открывается, значит сеть работает.',
            evidence: [
              for (final r in tcpFailed) '${r.host}:${r.port} — ${_tcpDesc(r)}',
              'Контрольный сайт доступен: да',
            ],
            confidence: 0.6,
            severity: FindingSeverity.critical,
          ),
        );
      } else if (anyRefused && control) {
        findings.add(
          Finding(
            kind: BlockKind.rstInjected,
            title: 'Соединение отклоняется сразу (RST)',
            detail:
                'Сервер не отвечает, соединение сбрасывается — похоже на RST-инъекцию.',
            evidence: [
              for (final r in tcpFailed) '${r.host}:${r.port} — ${_tcpDesc(r)}',
              'Контрольный сайт доступен: да',
            ],
            confidence: 0.5,
            severity: FindingSeverity.warning,
          ),
        );
      }
    }

    // 5. Заглушка вместо сайта.
    final blockMarker = httpResult?.blockPageMarker;
    if (blockMarker != null) {
      findings.add(
        Finding(
          kind: BlockKind.blockPage,
          title: 'Вместо сайта отдают страницу-заглушку',
          detail: 'Сервер ответил, но содержимое — блокировочная заглушка.',
          evidence: [
            'Маркер: $blockMarker',
            if (httpResult?.statusCode != null)
              'HTTP ${httpResult!.statusCode}',
            if (httpResult?.finalUrl != null)
              'Итоговый URL: ${httpResult!.finalUrl}',
          ],
          confidence: 0.85,
          severity: FindingSeverity.critical,
        ),
      );
    }

    // 6. Перехват TLS: сертификат выпущен не тем, кем должен быть.
    final realTlsOk = realTls.where((r) => r.success).toList();
    for (final tls in realTlsOk) {
      final issuer = tls.issuer ?? '';
      final isMitm = _mitmIssuers.any((m) => issuer.contains(m));
      // Несовпадение имени доказываем только по subjectAltName: без него мы
      // не знаем, какие имена вообще есть в сертификате, и обвинять некого.
      final nameMismatch = host.isNotEmpty &&
          tls.sanNames.isNotEmpty &&
          !tls.subjectMatches(host);
      if (isMitm) {
        findings.add(
          Finding(
            kind: BlockKind.mitm,
            title: 'TLS перехватывается: сертификат от государственного УЦ',
            detail:
                'Issuer сертификата указывает на российский удостоверяющий центр — '
                'трафик вскрывается на стороне оператора.',
            evidence: [
              'Issuer: $issuer',
              'Subject: ${tls.subject ?? "—"}',
            ],
            confidence: 0.9,
            severity: FindingSeverity.critical,
          ),
        );
      } else if (nameMismatch) {
        findings.add(
          Finding(
            kind: BlockKind.mitm,
            title: 'Сертификат не соответствует домену',
            detail: 'В сертификате нет имени «$host», хотя рукопожатие прошло. '
                'Похоже на подмену сертификата.',
            evidence: [
              'Subject: ${tls.subject ?? "—"}',
              'Имена в сертификате: ${tls.sanNames.join(", ")}',
              'Ожидали имя: $host',
            ],
            confidence: 0.5,
            severity: FindingSeverity.warning,
          ),
        );
      }
    }

    // Итоговый вердикт — по самой «тяжёлой» находке.
    final ordered = <BlockKind>[
      BlockKind.dnsBlocked,
      BlockKind.dnsHijacked,
      BlockKind.sniBlocked,
      BlockKind.rstInjected,
      BlockKind.blockPage,
      BlockKind.mitm,
      BlockKind.ipBlocked,
      BlockKind.tlsReset,
      BlockKind.inconclusive,
      BlockKind.unknown,
    ];

    var kind = BlockKind.none;
    for (final candidate in ordered) {
      if (findings.any((f) => f.kind == candidate)) {
        kind = candidate;
        break;
      }
    }

    // Если сайт при этом открывается, отсутствие эталона — не повод сомневаться
    // в доступе: это замечание к полноте проверки, а не повод для тревоги.
    final siteReachable =
        tlsResults.any((r) => r.success) || (httpResult?.isSuccess ?? false);
    if (kind == BlockKind.inconclusive && siteReachable) {
      kind = BlockKind.none;
    }

    // Уверенность считаем по находкам, поддерживающим выбранный вердикт.
    final relevant = findings.where((f) => f.kind == kind).toList();
    final confidence = switch (kind) {
      BlockKind.none => findings.isEmpty
          ? 0.9
          : (findings.every((f) => f.severity == FindingSeverity.info)
              ? 0.7
              : 0.5),
      _ => relevant.isNotEmpty
          ? relevant.map((f) => f.confidence).reduce((a, b) => a > b ? a : b)
          : 0.3,
    };

    final dnsBroken = localResolutionFailed && controlResolved == false;

    return Verdict(
      kind: kind,
      confidence: confidence,
      summary: _summarize(
        kind,
        host,
        referenceAvailable: referenceAddresses.isNotEmpty,
        controlResolved: controlResolved,
        dnsBroken: dnsBroken,
      ),
      findings: findings,
      recommendations: _recommendAll(
        kind: kind,
        criticalKinds: findings
            .where((f) => f.severity == FindingSeverity.critical)
            .map((f) => f.kind)
            .toSet(),
        dnsBroken: dnsBroken,
      ),
    );
  }

  /// Советы по вердикту и по всем критическим находкам.
  ///
  /// Если домен заблокирован и на уровне DNS, и по SNI, нужны оба совета —
  /// смена DNS не поможет против фильтрации по имени. Обходные советы
  /// отсеиваются по [includeBypassAdvice].
  List<String> _recommendAll({
    required BlockKind kind,
    required Set<BlockKind> criticalKinds,
    required bool dnsBroken,
  }) {
    if (!recommendationsEnabled) return const [];

    final out = <String>[];
    void add(BlockKind candidate) {
      for (final advice in _recommend(candidate, dnsBroken: dnsBroken)) {
        if (advice.bypass && !includeBypassAdvice) continue;
        if (out.contains(advice.text)) continue;
        out.add(advice.text);
      }
    }

    add(kind);
    for (final candidate in criticalKinds) {
      add(candidate);
    }
    return out;
  }

  String _summarize(
    BlockKind kind,
    String host, {
    required bool referenceAvailable,
    required bool? controlResolved,
    required bool dnsBroken,
  }) {
    switch (kind) {
      case BlockKind.none:
        return 'Доступ к $host работает, признаков блокировки не найдено.';
      case BlockKind.dnsBlocked:
        if (referenceAvailable) {
          return 'Домен не резолвится через ваш DNS, хотя по эталонному '
              'резолверу адреса есть. Блокировка на уровне DNS.';
        }
        return 'Ваш DNS не находит домен, хотя контрольный домен резолвится. '
            'Похоже на блокировку на уровне DNS.';
      case BlockKind.dnsHijacked:
        return 'Ответ DNS подменяется: адреса или TTL не совпадают с эталонными.';
      case BlockKind.sniBlocked:
        return 'Соединение устанавливается, но TLS с именем «$host» срывается. Фильтрация по имени домена (SNI).';
      case BlockKind.rstInjected:
        return 'Соединение сбрасывается на стороне оператора — типичная RST-инъекция.';
      case BlockKind.blockPage:
        return 'Сайт отвечает, но вместо содержимого отдаёт страницу-заглушку.';
      case BlockKind.mitm:
        return 'TLS перехватывается: сертификат выдан не для этого домена.';
      case BlockKind.ipBlocked:
        return 'TCP-соединение не устанавливается, хотя другие сайты открываются.';
      case BlockKind.tlsReset:
        return 'TLS-рукопожатие не завершается — соединение «тихо» сбрасывается.';
      case BlockKind.inconclusive:
        if (dnsBroken) {
          return 'Резолвер не отвечает даже на контрольный домен — сломана работа '
              'DNS, а не проверяемый сайт. Определить блокировку не удалось.';
        }
        if (controlResolved == true) {
          return 'Контрольный домен резолвится, а «$host» — нет. Похоже на '
              'блокировку, но подтвердить её без эталонного резолвера нельзя.';
        }
        return 'Данных недостаточно: резолвер не ответил, эталонный резолвер '
            'недоступен. Причину определить не удалось.';
      case BlockKind.unknown:
        return 'Точную причину определить не удалось, но есть подозрения.';
    }
  }

  List<Advice> _recommend(BlockKind kind, {required bool dnsBroken}) {
    switch (kind) {
      case BlockKind.dnsBlocked:
      case BlockKind.dnsHijacked:
        return const [
          Advice(
            'Смените DNS на зашифрованный (DoH/DoT): 77.88.8.8 или 195.46.39.39 '
            '(Яндекс), 1.1.1.1, 8.8.8.8.',
            bypass: true,
          ),
          Advice('Проверьте, не подменяет ли ответы ваш роутер или провайдер.'),
          Advice(
            'Обратитесь к оператору связи: приложите отчёт о проверке и '
            'зафиксируйте номер заявки.',
          ),
        ];
      case BlockKind.inconclusive:
        if (dnsBroken) {
          return const [
            Advice(
              'Проверьте Private DNS (Android): если он включён, отключите его или '
              'укажите доступный сервер (например, dns.yandex.net).',
            ),
            Advice(
              'Откройте любой сайт в браузере: если он работает, а приложение — нет, '
              'то у браузере включён собственный DoH, а системный DNS не работает.',
            ),
            Advice(
                'Перезапустите сеть или VPN: нередко DNS поднимается после этого.'),
          ];
        }
        return const [
          Advice(
            'Эталонные DoH-резолверы Cloudflare и Google в некоторых странах '
            'заблокированы — попробуйте Яндекс DNS (77.88.8.8).',
            bypass: true,
          ),
          Advice(
            'Повторите проверку в другой сети: домашний интернет и мобильный '
            'интернет ведут себя по-разному.',
          ),
        ];
      case BlockKind.sniBlocked:
        return const [
          Advice(
            'Помогает фрагментация TLS (GoodbyeDPI, zapret, ByeDPI) — она скрывает имя домена.',
            bypass: true,
          ),
          Advice('Надёжнее — VPN/прокси с шифрованием имени (ECH).',
              bypass: true),
          Advice(
            'Фильтруют именно по имени домена: соединение устанавливается, а '
            'рукопожатие срывается только с настоящим именем. Приложите отчёт о '
            'проверке к обращению в оператора связи.',
          ),
        ];
      case BlockKind.rstInjected:
        return const [
          Advice(
            'Пробуйте ByeDPI/GoodbyeDPI/zapret: они меняют картину трафика так, чтобы RST-инъекция не срабатывала.',
            bypass: true,
          ),
          Advice('Как запасной вариант — VPN или прокси.', bypass: true),
          Advice(
            'Соединение сбрасывается на стороне оператора — приложите отчёт о '
            'проверке к обращению в оператора связи.',
          ),
        ];
      case BlockKind.blockPage:
        return const [
          Advice(
            'Заглушку отдаёт оператор — смените DNS или используйте зашифрованный DNS.',
            bypass: true,
          ),
          Advice(
              'Проверьте домен в разных сетях (домашний интернет / мобильный).'),
          Advice(
            'Приложите отчёт о проверке к обращению в оператора связи — он подходит '
            'и для обращения в Роскомнадзор.',
          ),
        ];
      case BlockKind.mitm:
        return const [
          Advice(
            'Сертификат выдан государственным УЦ — трафик вскрывается. Используйте '
            'HTTPS-фиксацию в браузере или отключите её.',
            bypass: true,
          ),
          Advice(
              'Убедитесь, что на устройстве нет подозрительных корневых сертификатов.'),
          Advice(
            'Сообщите о подмене оператору связи и приложите отчёт о проверке.',
          ),
        ];
      case BlockKind.ipBlocked:
        return const [
          Advice(
            'Блокируется адрес — смените DNS, чтобы получить другой IP того же сайта.',
            bypass: true,
          ),
          Advice('Или используйте VPN/прокси.', bypass: true),
          Advice(
            'Обратитесь к оператору связи с отчётом о проверке: по адресу фильтруют '
            'на стороне сети.',
          ),
        ];
      default:
        return const [];
    }
  }

  String _tlsDesc(TlsResult r) {
    if (r.error == null) return 'успех';
    final kind = switch (r.errorKind) {
      TlsErrorKind.connectionReset => 'соединение сброшено (RST)',
      TlsErrorKind.timeout => 'таймаут',
      TlsErrorKind.certificateMismatch => 'несовпадение сертификата',
      TlsErrorKind.handshakeFailed => 'рукопожатие отклонено',
      _ => 'ошибка',
    };
    return '$kind${r.error != null ? ': ${r.error}' : ''}';
  }

  String _tcpDesc(TcpResult r) {
    return switch (r.outcome) {
      TcpOutcome.connected => 'соединение установлено',
      TcpOutcome.refused => 'соединение отклонено (RST)',
      TcpOutcome.timeout => 'таймаут',
      TcpOutcome.error => 'сетевая ошибка',
    };
  }
}

extension _FirstOrNull<T> on Iterable<T> {
  T? get firstOrNull => isEmpty ? null : first;
}
