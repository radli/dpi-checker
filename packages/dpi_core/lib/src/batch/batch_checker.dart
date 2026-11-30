/// Пакетная проверка: прогон по списку доменов с ограничением параллелизма.
library;

import 'dart:async';
import 'dart:math';

import '../site_checker.dart';
import 'batch_models.dart';

/// Проверяет список доменов подряд.
///
/// Параллелизм ограничен: одновременно много хостов — это и нагрузка на сеть,
/// и риск сработать защиту от DDoS у проверяемого ресурса.
class BatchChecker {
  const BatchChecker({
    required this.checker,
    this.concurrency = 4,
    this.attempts = 2,
    this.pause = const Duration(seconds: 2),
  });

  /// Проверка одного сайта.
  final SiteChecker checker;

  /// Сколько хостов проверять одновременно.
  final int concurrency;

  /// Сколько попыток делать на хост, если первый результат — проблемный.
  final int attempts;

  /// Пауза между попытками.
  final Duration pause;

  /// Проверяет [targets] и, если задана, контрольную группу [control].
  ///
  /// [onProgress] вызывается после каждого хоста: `(готово, всего, хост)`.
  Future<BatchCheckResult> run(
    List<String> targets, {
    List<String> control = const [],
    void Function(int done, int total, String host)? onProgress,
  }) async {
    final startedAt = DateTime.now();
    final total = targets.length + control.length;
    var done = 0;
    var index = 0;

    final items = <BatchItem>[];
    final controlItems = <BatchItem>[];

    Future<void> worker(
        List<String> hosts, void Function(BatchItem) sink) async {
      while (true) {
        // Индекс общий для всех воркеров: иначе каждый прошёл бы весь список
        // заново и один хост проверялся бы concurrency раз.
        final current = index++;
        if (current >= hosts.length) return;
        final host = hosts[current];
        final item = await _checkHost(host);
        sink(item);
        done++;
        onProgress?.call(done, total, host);
      }
    }

    Future<void> runGroup(
        List<String> hosts, void Function(BatchItem) sink) async {
      if (hosts.isEmpty) return;
      index = 0;
      final count = max(1, min(concurrency, hosts.length));
      await Future.wait([
        for (var i = 0; i < count; i++) worker(hosts, sink),
      ]);
    }

    // Контрольную группу проверяем первой: если сеть не работает, выводы по
    // целям будут недостоверны, и об этом лучше сказать сразу.
    await runGroup(control, controlItems.add);
    await runGroup(targets, items.add);

    return BatchCheckResult(
      items: items,
      control: controlItems,
      summary: _summarize(items, controlItems),
      startedAt: startedAt,
      finishedAt: DateTime.now(),
    );
  }

  Future<BatchItem> _checkHost(String host) async {
    BatchItem? last;
    String? error;
    var used = 0;

    for (var attempt = 1; attempt <= max(1, attempts); attempt++) {
      used = attempt;
      try {
        final result = await checker.check(host);
        last = BatchItem(
          host: host,
          status: BatchStatus.of(result.verdict?.kind),
          result: result,
          verdict: result.verdict,
          attempts: used,
        );
        // Успех перепроверять незачем — вердикт о блокировке тоже устойчив.
        if (last.status == BatchStatus.available) break;
      } catch (e) {
        error = '$e';
        // Если вердикт уже есть, не выбрасываем его из-за сбоя повторной
        // попытки: «заблокирован» информативнее, чем «не отвечает».
        if (last == null || last.verdict == null) {
          last = BatchItem(
            host: host,
            status: BatchStatus.down,
            error: error,
            attempts: used,
          );
        }
      }
      if (attempt < max(1, attempts)) {
        await Future<void>.delayed(pause);
      }
    }

    return last ??
        BatchItem(
          host: host,
          status: BatchStatus.down,
          error: error ?? 'Проверка не выполнена',
          attempts: used,
        );
  }

  BatchSummary _summarize(List<BatchItem> items, List<BatchItem> control) {
    var available = 0;
    var blocked = 0;
    var degraded = 0;
    var down = 0;

    for (final item in items) {
      switch (item.status) {
        case BatchStatus.available:
          available++;
        case BatchStatus.blocked:
          blocked++;
        case BatchStatus.degraded:
          degraded++;
        case BatchStatus.down:
          down++;
      }
    }

    var controlAvailable = 0;
    for (final item in control) {
      if (item.status == BatchStatus.available) controlAvailable++;
    }

    return BatchSummary(
      total: items.length,
      available: available,
      blocked: blocked,
      degraded: degraded,
      down: down,
      controlTotal: control.length,
      controlAvailable: controlAvailable,
    );
  }
}

/// Собирает текстовую сводку по пакетной проверке.
String describeBatch(BatchCheckResult result) {
  final buffer = StringBuffer();
  final summary = result.summary;

  // Цели и контрольная группа считаются по отдельности: «проверено хостов: 2»
  // при трёх реальных проверках сбивало бы с толку.
  buffer.writeln(
    'Проверено хостов: ${summary.total + summary.controlTotal} '
    '(целей: ${summary.total}, контрольных: ${summary.controlTotal})',
  );
  buffer.writeln(summary.describe());

  if (summary.controlTotal > 0) {
    // Считаем именно доступные: «0 из 1 доступны» читается верно, а «0 из 1
    // недоступны» противоречило бы самому себе.
    buffer.writeln(
      'Контрольная группа: ${summary.controlAvailable} из ${summary.controlTotal} '
      'доступны — ${summary.networkWorks ? 'сеть работает' : 'сеть не работает, выводы недостоверны'}',
    );
  }

  final problems = result.problems;
  if (problems.isNotEmpty) {
    buffer.writeln();
    buffer.writeln('Проблемные ресурсы:');
    for (final item in problems) {
      buffer.writeln('- ${item.host} — ${item.shortVerdict}');
    }
  }

  return buffer.toString();
}
