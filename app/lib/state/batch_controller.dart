import 'dart:async';

import 'package:dpi_core/dpi_core.dart';
import 'package:flutter/foundation.dart';

/// Состояние пакетной проверки списка доменов.
class BatchController extends ChangeNotifier {
  BatchController({required CheckerConfig config})
      : _config = config,
        _batch = BatchChecker(
          checker: SiteChecker(
            options: SiteCheckOptions.fromConfig(config),
            classifier: DpiClassifier(
              recommendationsEnabled: config.recommendationsEnabled,
              includeBypassAdvice: config.includeBypassAdvice,
            ),
          ),
          concurrency: config.concurrency,
          attempts: config.attempts,
        );

  final CheckerConfig _config;
  final BatchChecker _batch;

  /// Итог последнего прогона.
  BatchCheckResult? result;

  /// Ошибка, если прогон сорвался целиком.
  String? error;

  /// Идёт ли проверка.
  bool running = false;

  /// Сколько хостов проверено.
  int done = 0;

  /// Сколько всего хостов в прогоне.
  int total = 0;

  /// Хост, который проверяется прямо сейчас.
  String? currentHost;

  DateTime? _lastRunAt;
  Timer? _ticker;

  /// Сколько осталось до следующей проверки.
  ///
  /// Пауза нужна, чтобы не долбить ресурсы и не попасть под защиту от DDoS.
  Duration get cooldownLeft {
    final last = _lastRunAt;
    if (last == null) return Duration.zero;
    final left = _config.cooldown - DateTime.now().difference(last);
    return left.isNegative ? Duration.zero : left;
  }

  /// Можно ли запускать проверку прямо сейчас.
  bool get canRun => !running && cooldownLeft == Duration.zero;

  /// Запускает проверку списка [targets] и контрольной группы [control].
  Future<void> run({
    required List<String> targets,
    required List<String> control,
  }) async {
    if (running) return;
    if (targets.isEmpty && control.isEmpty) return;

    running = true;
    error = null;
    result = null;
    done = 0;
    total = targets.length + control.length;
    currentHost = null;
    notifyListeners();

    try {
      result = await _batch.run(
        targets,
        control: control,
        onProgress: (finished, count, host) {
          done = finished;
          total = count;
          currentHost = host;
          notifyListeners();
        },
      );
      _lastRunAt = DateTime.now();
      _startTicker();
    } catch (e) {
      error = '$e';
    } finally {
      running = false;
      currentHost = null;
      notifyListeners();
    }
  }

  /// Обновляет обратный отсчёт паузы раз в секунду.
  void _startTicker() {
    _ticker?.cancel();
    _ticker = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (cooldownLeft == Duration.zero) {
        timer.cancel();
        _ticker = null;
      }
      notifyListeners();
    });
  }

  @override
  void dispose() {
    _ticker?.cancel();
    super.dispose();
  }
}
