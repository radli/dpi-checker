import 'dart:io';

import 'package:dpi_core/dpi_core.dart';
import 'package:flutter/foundation.dart';

/// Состояние модуля доказательств «Данные для провайдера».
///
/// Собирает фактический вывод системных утилит (ping, traceroute, curl),
/// готовит текст обращения и выгружает отчёт в файл.
class EvidenceController extends ChangeNotifier {
  EvidenceController({required CheckerConfig config})
      : _collector = EvidenceCollector(
          platform: HostPlatform.detect(),
          commandTimeout: config.commandTimeout,
        );

  final EvidenceCollector _collector;

  /// Идёт ли сбор улик.
  bool running = false;

  /// Какой инструмент сейчас выполняется.
  EvidenceTool? currentTool;

  /// Собранные улики.
  EvidenceBundle? bundle;

  /// Домены, которые не открылись при проверке списка.
  ///
  /// Технические улики снимаются по одному хосту, а в обращении перечисляются
  /// все недоступные домены — список хранится здесь.
  List<UnavailableHost> unavailableHosts = const [];

  /// Сведения о подключении — если их собрали.
  IpInfo? ipInfo;

  /// Тексты обращений по всем адресатам.
  Map<ComplaintTarget, String> complaints = const {};

  /// Данные заявителя.
  ApplicantDetails applicant = const ApplicantDetails();

  /// Ошибка, если сбор сорвался.
  String? error;

  /// Куда сохранили отчёт.
  String? savedPath;

  /// Идёт ли сбор сведений о подключении.
  bool collectingIpInfo = false;

  /// Можно ли собирать улики сейчас.
  bool get canCollect => !running;

  /// Есть ли в системе утилиты для сбора улик.
  ///
  /// На Android системных программ нет, поэтому замеры делает само
  /// приложение — интерфейс должен говорить об этом прямо.
  bool get usesSystemUtilities => _collector.hasSystemUtilities;

  /// Собирает улики по хосту [host].
  Future<void> collect(
    String host, {
    String? referenceAddress,
  }) async {
    if (running) return;

    running = true;
    error = null;
    currentTool = null;
    notifyListeners();

    try {
      bundle = await _collector.collect(
        host,
        referenceAddress: referenceAddress,
        onProgress: (tool, done) {
          currentTool = done ? null : tool;
          notifyListeners();
        },
      );
      _rebuildComplaints();
    } catch (e) {
      error = '$e';
    } finally {
      running = false;
      currentTool = null;
      notifyListeners();
    }
  }

  /// Собирает сведения о внешнем адресе, операторе и ASN.
  ///
  /// Вызывается только по кнопке: сторонний сервис видит адрес пользователя.
  Future<void> collectIpInfo() async {
    if (collectingIpInfo) return;

    collectingIpInfo = true;
    error = null;
    notifyListeners();

    try {
      ipInfo = await const IpInfoCollector().collect();
      _rebuildComplaints();
    } catch (e) {
      error = '$e';
    } finally {
      collectingIpInfo = false;
      notifyListeners();
    }
  }

  /// Обновляет данные заявителя и пересобирает тексты обращений.
  void updateApplicant(ApplicantDetails value) {
    applicant = value;
    _rebuildComplaints();
    notifyListeners();
  }

  /// Пересобирает тексты обращений под текущие данные.
  void _rebuildComplaints() {
    final result = _lastResult;
    if (result == null) {
      complaints = const {};
      return;
    }
    complaints = const ComplaintSetBuilder().buildAll(
      result: result,
      applicant: applicant,
      evidence: bundle,
      ipInfo: ipInfo,
      unavailableHosts: unavailableHosts,
    );
  }

  SiteCheckResult? _lastResult;

  /// Запоминает результат проверки, к которому относятся улики.
  ///
  /// При смене хоста старые улики не подходят: они сняты по другому домену.
  void attachResult(SiteCheckResult result) {
    final changed =
        _lastResult?.host.toLowerCase() != result.host.toLowerCase();
    _lastResult = result;
    if (changed) bundle = null;
    _rebuildComplaints();
    notifyListeners();
  }

  /// Запоминает домены, которые не открылись при проверке списка.
  void attachUnavailableHosts(List<UnavailableHost> hosts) {
    unavailableHosts = hosts;
    _rebuildComplaints();
    notifyListeners();
  }

  /// Текст обращения к [target].
  String complaintFor(ComplaintTarget target) => complaints[target] ?? '';

  /// Отчёт в выбранном формате.
  String report(ReportFormat format) {
    final result = _lastResult;
    if (result == null) return '';
    return const ReportExporter().build(
      format,
      result,
      evidence: bundle,
      ipInfo: ipInfo,
      unavailableHosts: unavailableHosts,
    );
  }

  /// Сохраняет отчёт в [directory] и возвращает путь.
  Future<String?> saveReport(
    ReportFormat format,
    String directory,
  ) async {
    final result = _lastResult;
    if (result == null) return null;

    final content = report(format);
    if (content.isEmpty) return null;

    try {
      final exporter = const ReportExporter();
      final file = await const ReportWriter().write(
        Directory(directory),
        exporter.fileName(format, result.host),
        content,
      );
      savedPath = file.path;
      error = null;
      notifyListeners();
      return savedPath;
    } catch (e) {
      error = 'Не удалось сохранить файл: $e';
      notifyListeners();
      return null;
    }
  }

  /// Каталог для выгрузки отчётов.
  ///
  /// Без нативных плагинов: на настольных системах — «Загрузки» из
  /// переменных окружения, на Android — внешний каталог приложения, который
  /// виден в файловом менеджере.
  Future<String> exportDirectory() async =>
      resolveExportDirectory(Platform.environment,
          isAndroid: Platform.isAndroid);
}

/// Вычисляет каталог для выгрузки отчётов.
///
/// [environment] — переменные окружения процесса, [isAndroid] — признак
/// Android. Функция чистая, чтобы её можно было проверить тестом.
String resolveExportDirectory(
  Map<String, String> environment, {
  required bool isAndroid,
}) {
  if (isAndroid) {
    // HOME у приложения на Android — это /data/user/0/<пакет>. Имя пакета
    // нужно, чтобы собрать путь к внешнему каталогу приложения:
    // /storage/emulated/0/Android/data/<пакет>/files. В отличие от общей
    // папки «Загрузки», он доступен без разрешений на запись.
    final home = environment['HOME'] ?? '';
    final segments = home.split('/');
    final package = segments.isEmpty ? '' : segments.last;
    if (package.isNotEmpty && package != 'data') {
      return '/storage/emulated/0/Android/data/$package/files';
    }
    return '/storage/emulated/0/Download';
  }

  final home = environment['HOME'] ??
      environment['USERPROFILE'] ??
      Directory.current.path;
  return '$home${Platform.pathSeparator}Downloads';
}
