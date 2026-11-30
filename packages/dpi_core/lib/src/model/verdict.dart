/// Итоговый вердикт о блокировке.
library;

/// Что именно мешает доступу.
enum BlockKind {
  /// Подмена DNS-ответа.
  dnsHijacked('Подмена DNS', 'dns_hijacked'),

  /// Домен не резолвится (блокировка на уровне DNS).
  dnsBlocked('Блокировка DNS', 'dns_blocked'),

  /// Блокируют адрес/IP (порт не отвечает).
  ipBlocked('Блокировка по IP', 'ip_blocked'),

  /// Фильтруют по имени домена в TLS (SNI).
  sniBlocked('Фильтрация по SNI', 'sni_blocked'),

  /// Инъекция TCP RST.
  rstInjected('Инъекция RST', 'rst_injected'),

  /// Вместо сайта отдают страницу-заглушку.
  blockPage('Страница-заглушка', 'block_page'),

  /// Перехват TLS (сертификат чужой).
  mitm('Перехват TLS (MITM)', 'mitm'),

  /// Сброс TLS-соединения без явной причины.
  tlsReset('Сброс TLS', 'tls_reset'),

  /// Данных недостаточно: резолвер или эталон недоступны, причину назвать нельзя.
  inconclusive('Не удалось определить', 'inconclusive'),

  /// Не разобрались.
  unknown('Не определено', 'unknown'),

  /// Всё в порядке.
  none('Доступен', 'clean');

  const BlockKind(this.title, this.code);

  /// Человекочитаемое название.
  final String title;

  /// Машиночитаемый код.
  final String code;
}

/// Важность находки.
enum FindingSeverity {
  info,
  warning,
  critical,
}

/// Одна находка с доказательством.
class Finding {
  const Finding({
    required this.kind,
    required this.title,
    this.detail,
    this.evidence = const [],
    this.confidence = 0.5,
    this.severity = FindingSeverity.warning,
  });

  final BlockKind kind;
  final String title;
  final String? detail;

  /// Доказательства: конкретные значения, а не «что-то сломалось».
  final List<String> evidence;

  /// Уверенность 0..1.
  final double confidence;
  final FindingSeverity severity;
}

/// Итоговый вердикт.
class Verdict {
  const Verdict({
    required this.kind,
    required this.confidence,
    required this.summary,
    this.findings = const [],
    this.recommendations = const [],
  });

  final BlockKind kind;
  final double confidence;

  /// Короткий вывод на человеческом языке.
  final String summary;

  final List<Finding> findings;

  /// Что можно сделать.
  final List<String> recommendations;

  bool get isClean => kind == BlockKind.none;
}
