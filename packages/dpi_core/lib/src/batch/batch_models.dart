/// Итоги пакетной проверки списка доменов.
library;

import '../model/net_models.dart';
import '../model/verdict.dart';

/// Как хост попал в итог пакетной проверки.
enum BatchStatus {
  /// Сайт открывается.
  available('Доступен'),

  /// Есть признаки блокировки.
  blocked('Заблокирован'),

  /// Что-то нашлось, но причину назвать нельзя.
  degraded('Неясно'),

  /// Не удалось достучаться вовсе.
  down('Не отвечает');

  const BatchStatus(this.label);

  /// Человекочитаемое название.
  final String label;

  /// Раскладывает вердикт по корзинам.
  static BatchStatus of(BlockKind? kind) {
    if (kind == null) return BatchStatus.down;
    return switch (kind) {
      BlockKind.none => BatchStatus.available,
      BlockKind.dnsBlocked ||
      BlockKind.dnsHijacked ||
      BlockKind.sniBlocked ||
      BlockKind.rstInjected ||
      BlockKind.blockPage ||
      BlockKind.mitm ||
      BlockKind.ipBlocked =>
        BatchStatus.blocked,
      _ => BatchStatus.degraded,
    };
  }
}

/// Результат проверки одного хоста.
class BatchItem {
  const BatchItem({
    required this.host,
    required this.status,
    this.result,
    this.verdict,
    this.error,
    this.attempts = 1,
  });

  /// Проверяемый домен.
  final String host;

  /// Итог проверки.
  final BatchStatus status;

  /// Полный результат проверки — если она дошла до конца.
  final SiteCheckResult? result;

  /// Вердикт по хосту.
  final Verdict? verdict;

  /// Ошибка, если проверка сорвалась целиком.
  final String? error;

  /// Сколько попыток понадобилось.
  final int attempts;

  /// Вердикт одним коротким куском текста.
  String get shortVerdict {
    if (error != null) return error!;
    final v = verdict;
    if (v == null) return 'Нет данных';
    return '${v.kind.title} (${(v.confidence * 100).round()}%)';
  }
}

/// Сводка по пакетной проверке.
class BatchSummary {
  const BatchSummary({
    this.total = 0,
    this.available = 0,
    this.blocked = 0,
    this.degraded = 0,
    this.down = 0,
    this.controlTotal = 0,
    this.controlAvailable = 0,
  });

  /// Сколько хостов проверяли.
  final int total;

  /// Сколько доступны.
  final int available;

  /// Сколько заблокировано.
  final int blocked;

  /// Сколько с неясным результатом.
  final int degraded;

  /// Сколько не отвечают.
  final int down;

  /// Сколько хостов в контрольной группе.
  final int controlTotal;

  /// Сколько из них открывается — это главный признак, что сеть работает.
  final int controlAvailable;

  /// true — сеть в принципе исправна (контрольная группа отвечает).
  bool get networkWorks => controlTotal == 0 || controlAvailable > 0;

  /// true — есть хосты с признаками блокировки.
  bool get hasBlocked => blocked > 0;

  /// true — есть хосты, которые не отвечают.
  bool get hasDown => down > 0;

  /// Короткое описание сводки.
  String describe() {
    if (total == 0) return 'Ничего не проверяли';
    final parts = <String>[
      if (available > 0) '$available доступно',
      if (blocked > 0) '$blocked заблокировано',
      if (degraded > 0) '$degraded неясно',
      if (down > 0) '$down не отвечает',
    ];
    return parts.join(', ');
  }
}

/// Итог пакетной проверки.
class BatchCheckResult {
  const BatchCheckResult({
    required this.items,
    required this.control,
    required this.summary,
    required this.startedAt,
    required this.finishedAt,
  });

  /// Проверяемые ресурсы.
  final List<BatchItem> items;

  /// Контрольная группа: эти должны открываться всегда.
  final List<BatchItem> control;

  /// Сводка по всем хостам.
  final BatchSummary summary;

  final DateTime startedAt;
  final DateTime finishedAt;

  /// Только проблемные хосты — их и стоит смотреть.
  List<BatchItem> get problems => [
        for (final item in items)
          if (item.status != BatchStatus.available) item
      ];

  /// Длительность проверки.
  Duration get duration => finishedAt.difference(startedAt);
}
