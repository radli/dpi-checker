import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

/// Подставной проверяльщик: отдаёт заранее заданные вердикты.
class _FakeChecker extends SiteChecker {
  _FakeChecker(this._responses);

  /// Хост → последовательность вердиктов по попыткам.
  final Map<String, List<BlockKind>> _responses;

  /// Все вызовы — по ним видно порядок и число попыток.
  final List<String> calls = [];

  @override
  Future<SiteCheckResult> check(
    String input, {
    void Function(ProbeStage stage, bool done)? onProgress,
  }) async {
    calls.add(input);
    final kinds = _responses[input] ?? const [BlockKind.none];
    final attempt = calls.where((c) => c == input).length - 1;
    final kind = kinds[attempt < kinds.length ? attempt : kinds.length - 1];

    return SiteCheckResult(
      url: 'https://$input',
      host: input,
      checkedAt: DateTime(2026),
      verdict: Verdict(kind: kind, confidence: 0.9, summary: ''),
    );
  }
}

void main() {
  group('Пакетная проверка', () {
    test('сводит результаты по корзинам', () async {
      final checker = _FakeChecker({
        'ok.ru': [BlockKind.none],
        'blocked.ru': [BlockKind.dnsBlocked],
        'filtered.ru': [BlockKind.sniBlocked],
      });
      final batch = BatchChecker(checker: checker, attempts: 1);

      final result = await batch.run(['ok.ru', 'blocked.ru', 'filtered.ru']);

      expect(result.summary.total, 3);
      expect(result.summary.available, 1);
      expect(result.summary.blocked, 2);
      expect(result.summary.degraded, 0);
      expect(result.summary.hasBlocked, isTrue);
    });

    test('контрольная группа проверяется первой и живёт отдельно', () async {
      final checker = _FakeChecker({
        'control.ru': [BlockKind.none],
        'target.ru': [BlockKind.none],
      });
      final batch = BatchChecker(checker: checker, attempts: 1);

      final result = await batch.run(
        ['target.ru'],
        control: ['control.ru'],
      );

      expect(checker.calls.first, 'control.ru',
          reason: 'сначала сеть, потом цели — иначе выводы недостоверны');
      expect(result.control.single.host, 'control.ru');
      expect(result.items.single.host, 'target.ru');
      expect(result.summary.controlTotal, 1);
      expect(result.summary.controlAvailable, 1);
      expect(result.summary.networkWorks, isTrue);
    });

    test('недоступная контрольная группа означает, что сеть не работает',
        () async {
      final checker = _FakeChecker({
        'control.ru': [BlockKind.dnsBlocked],
        'target.ru': [BlockKind.none],
      });
      final batch = BatchChecker(checker: checker, attempts: 1);

      final result = await batch.run(
        ['target.ru'],
        control: ['control.ru'],
      );

      expect(result.summary.networkWorks, isFalse);
    });

    test('проблемный хост проверяется повторно, успешный — нет', () async {
      final checker = _FakeChecker({
        'ok.ru': [BlockKind.none],
        'blocked.ru': [BlockKind.dnsBlocked, BlockKind.dnsBlocked],
      });
      final batch = BatchChecker(
        checker: checker,
        attempts: 2,
        pause: Duration.zero,
      );

      final result = await batch.run(['ok.ru', 'blocked.ru']);

      expect(checker.calls.where((c) => c == 'ok.ru').length, 1);
      expect(checker.calls.where((c) => c == 'blocked.ru').length, 2);
      expect(
          result.items.firstWhere((i) => i.host == 'blocked.ru').attempts, 2);
    });

    test('упавшая проверка не роняет весь прогон', () async {
      final batch = BatchChecker(
        checker: _ThrowingChecker(),
        attempts: 1,
      );

      final result = await batch.run(['broken.ru']);

      expect(result.items.single.status, BatchStatus.down);
      expect(result.items.single.error, isNotNull);
    });

    test('сбой повторной попытки не выбрасывает уже полученный вердикт',
        () async {
      final batch = BatchChecker(
        checker: _FailingSecondAttemptChecker(),
        attempts: 2,
        pause: Duration.zero,
      );

      final result = await batch.run(['flaky.ru']);

      // Первый раз вердикт был, второй раз исключение — «заблокирован»
      // информативнее, чем «не отвечает».
      expect(result.items.single.status, BatchStatus.blocked);
      expect(result.items.single.verdict, isNotNull);
    });

    test('вердикты раскладываются по корзинам', () {
      expect(BatchStatus.of(BlockKind.none), BatchStatus.available);
      expect(BatchStatus.of(BlockKind.dnsBlocked), BatchStatus.blocked);
      expect(BatchStatus.of(BlockKind.sniBlocked), BatchStatus.blocked);
      expect(BatchStatus.of(BlockKind.mitm), BatchStatus.blocked);
      expect(BatchStatus.of(BlockKind.inconclusive), BatchStatus.degraded);
      expect(BatchStatus.of(null), BatchStatus.down);
    });

    test('текстовая сводка перечисляет проблемные ресурсы', () async {
      final checker = _FakeChecker({
        'ok.ru': [BlockKind.none],
        'blocked.ru': [BlockKind.dnsBlocked],
      });
      final batch = BatchChecker(checker: checker, attempts: 1);

      final result = await batch.run(['ok.ru', 'blocked.ru']);
      final text = describeBatch(result);

      expect(text, contains('Проверено хостов: 2 (целей: 2, контрольных: 0)'));
      expect(text, contains('blocked.ru'));
      expect(text, isNot(contains('- ok.ru')));
    });

    test('сводка считает доступные, а не недоступные в контрольной группе',
        () async {
      final checker = _FakeChecker({
        'control.ru': [BlockKind.dnsBlocked],
        'target.ru': [BlockKind.none],
      });
      final batch = BatchChecker(checker: checker, attempts: 1);

      final result = await batch.run(
        ['target.ru'],
        control: ['control.ru'],
      );
      final text = describeBatch(result);

      // «0 из 1 доступны» — верно. «0 из 1 недоступны» противоречило бы
      // самому себе и путало бы читателя.
      expect(text, contains('Контрольная группа: 0 из 1 доступны'));
      expect(text, isNot(contains('недоступны')));
      expect(text, contains('сеть не работает'));
    });

    test('сводка показывает работающую сеть, когда контрольная группа жива',
        () async {
      final checker = _FakeChecker({
        'control.ru': [BlockKind.none],
        'target.ru': [BlockKind.none],
      });
      final batch = BatchChecker(checker: checker, attempts: 1);

      final result = await batch.run(
        ['target.ru'],
        control: ['control.ru'],
      );
      final text = describeBatch(result);

      expect(text, contains('Контрольная группа: 1 из 1 доступны'));
      expect(text, contains('сеть работает'));
    });
  });
}

/// Проверяльщик, который всегда падает.
class _ThrowingChecker extends SiteChecker {
  @override
  Future<SiteCheckResult> check(
    String input, {
    void Function(ProbeStage stage, bool done)? onProgress,
  }) async {
    throw StateError('сеть недоступна');
  }
}

/// Проверяльщик: первая попытка даёт вердикт, вторая падает.
class _FailingSecondAttemptChecker extends SiteChecker {
  var _calls = 0;

  @override
  Future<SiteCheckResult> check(
    String input, {
    void Function(ProbeStage stage, bool done)? onProgress,
  }) async {
    _calls++;
    if (_calls > 1) throw StateError('соединение оборвалось');

    return SiteCheckResult(
      url: 'https://$input',
      host: input,
      checkedAt: DateTime(2026),
      verdict: Verdict(
        kind: BlockKind.sniBlocked,
        confidence: 0.85,
        summary: '',
      ),
    );
  }
}
