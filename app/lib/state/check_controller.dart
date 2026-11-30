import 'package:dpi_core/dpi_core.dart';
import 'package:flutter/foundation.dart';

/// Состояние проверки: прогресс по этапам и результат.
class CheckController extends ChangeNotifier {
  CheckController({required CheckerConfig config})
      : _checker = SiteChecker(
          options: SiteCheckOptions.fromConfig(config),
          classifier: DpiClassifier(
            recommendationsEnabled: config.recommendationsEnabled,
            includeBypassAdvice: config.includeBypassAdvice,
          ),
        );

  final SiteChecker _checker;

  SiteCheckResult? result;
  String? error;
  ProbeStage? currentStage;
  bool running = false;

  /// Запускает проверку [input].
  Future<void> run(String input) async {
    if (running) return;
    running = true;
    error = null;
    result = null;
    currentStage = ProbeStage.dns;
    notifyListeners();

    try {
      final res = await _checker.check(
        input,
        onProgress: (stage, done) {
          currentStage = stage;
          notifyListeners();
        },
      );
      result = res;
    } catch (e) {
      error = '$e';
    } finally {
      running = false;
      currentStage = null;
      notifyListeners();
    }
  }
}
