/// Классификация наблюдений в вердикт: что именно мешает доступу.
library;

import '../model/dns_models.dart';
import '../model/net_models.dart';
import '../model/verdict.dart';

/// Классификатор: наблюдения → вердикт.
class DpiClassifier {
  const DpiClassifier();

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
    String host = '',
  }) {
    final findings = <Finding>[];

    // 1. DNS: домен не резолвится, а по эталону — резолвится.
    final blockedAnomaly =
        dnsAnomalies.where((a) => a.kind == DnsAnomalyKind.blocked).firstOrNull;
    final sinkholeAnomaly = dnsAnomalies
        .where((a) => a.kind == DnsAnomalyKind.sinkhole)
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
    for (final anomaly in dnsAnomalies) {
      if (anomaly.kind == DnsAnomalyKind.blocked ||
          anomaly.kind == DnsAnomalyKind.sinkhole) {
        continue;
      }
      findings.add(
        Finding(
          kind: anomaly.kind == DnsAnomalyKind.ttlMismatch
              ? BlockKind.dnsHijacked
              : anomaly.kind == DnsAnomalyKind.dohBlocked
                  ? BlockKind.dnsBlocked
                  : BlockKind.dnsHijacked,
          title: anomaly.title,
          detail: anomaly.detail,
          evidence: anomaly.evidence,
          confidence: anomaly.confidence,
          severity: FindingSeverity.warning,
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
              if (noneOk) 'Без SNI: рукопожатие прошло',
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
              if (noneOk) 'Без SNI: рукопожатие прошло',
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
      final nameMismatch = host.isNotEmpty && !tls.subjectMatches(host);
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
            detail: 'Сертификат выдан для другого имени — это признак подмены.',
            evidence: [
              'Subject: ${tls.subject ?? "—"}',
              'Ожидали имя: $host',
            ],
            confidence: 0.5,
            severity: FindingSeverity.warning,
          ),
        );
      }
    }

    // Итоговый вердикт — по самой «тяжёлой» находке.
    final critical =
        findings.where((f) => f.severity == FindingSeverity.critical).toList();
    final ordered = <BlockKind>[
      BlockKind.dnsBlocked,
      BlockKind.dnsHijacked,
      BlockKind.sniBlocked,
      BlockKind.rstInjected,
      BlockKind.blockPage,
      BlockKind.mitm,
      BlockKind.ipBlocked,
      BlockKind.tlsReset,
      BlockKind.unknown,
    ];

    BlockKind kind = BlockKind.none;
    for (final candidate in ordered) {
      if (findings.any((f) => f.kind == candidate)) {
        kind = candidate;
        break;
      }
    }

    final confidence = critical.isNotEmpty
        ? critical.map((f) => f.confidence).reduce((a, b) => a > b ? a : b)
        : (findings.isNotEmpty
            ? findings.map((f) => f.confidence).reduce((a, b) => a > b ? a : b)
            : 0.9);

    return Verdict(
      kind: kind,
      confidence: confidence,
      summary: _summarize(kind, host),
      findings: findings,
      recommendations: _recommend(kind),
    );
  }

  String _summarize(BlockKind kind, String host) {
    switch (kind) {
      case BlockKind.none:
        return 'Доступ к $host работает, признаков блокировки не найдено.';
      case BlockKind.dnsBlocked:
        return 'Домен не резолвится через ваш DNS, хотя по эталонному DoH-резолверу адреса есть. Блокировка на уровне DNS.';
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
      case BlockKind.unknown:
        return 'Точную причину определить не удалось, но есть подозрения.';
    }
  }

  List<String> _recommend(BlockKind kind) {
    switch (kind) {
      case BlockKind.dnsBlocked:
      case BlockKind.dnsHijacked:
        return [
          'Смените DNS на зашифрованный (DoH/DoT): 1.1.1.1, 8.8.8.8 или 9.9.9.9.',
          'Проверьте, не подменяет ли ответы ваш роутер или провайдер.',
        ];
      case BlockKind.sniBlocked:
        return [
          'Помогает фрагментация TLS (GoodbyeDPI, zapret, ByeDPI) — она скрывает имя домена.',
          'Надёжнее — VPN/прокси с шифрованием имени (ECH).',
        ];
      case BlockKind.rstInjected:
        return [
          'Пробуйте ByeDPI/GoodbyeDPI/zapret: они меняют картину трафика так, чтобы RST-инъекция не срабатывала.',
          'Как запасной вариант — VPN или прокси.',
        ];
      case BlockKind.blockPage:
        return [
          'Заглушку отдаёт оператор — смените DNS или используйте зашифрованный DNS.',
          'Проверьте домен в разных сетях (домашний интернет / мобильный).',
        ];
      case BlockKind.mitm:
        return [
          'Сертификат выдан государственным УЦ — трафик вскрывается. Используйте HTTPS-фиксацию в браузере или отключите её.',
          'Убедитесь, что на устройстве нет подозрительных корневых сертификатов.',
        ];
      case BlockKind.ipBlocked:
        return [
          'Блокируется адрес — смените DNS, чтобы получить другой IP того же сайта.',
          'Или используйте VPN/прокси.',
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
