/// Модели модуля доказательств: улики, которые прикладывают к обращению.
library;

/// Инструмент сбора улик.
enum EvidenceTool {
  /// Проверка доступности узла по ICMP.
  ping('ping', 'Ping'),

  /// Трассировка маршрута до узла.
  traceroute('traceroute', 'Трассировка'),

  /// Диагностика DNS: системный резолвер против публичного.
  dns('dns', 'DNS'),

  /// TCP-соединение до узла: задержка и исход соединения.
  tcp('tcp', 'TCP'),

  /// TLS-рукопожатие с настоящим и с нейтральным SNI.
  tls('tls', 'TLS/SNI'),

  /// HTTP-запрос через системный DNS и через адрес из эталона.
  http('http', 'HTTP');

  const EvidenceTool(this.id, this.title);

  /// Короткий идентификатор — используется в JSON-отчёте.
  final String id;

  /// Человекочитаемое название.
  final String title;
}

/// Как получен вывод улики.
enum EvidenceSource {
  /// Приложение выполнило команду само.
  automatic,

  /// Пользователь вставил вывод вручную.
  manual,

  /// Команду выполнить не удалось — например, нужны права администратора.
  failed;

  bool get isUsable => this != EvidenceSource.failed;
}

/// Что собираем: системную утилиту или собственную пробу приложения.
///
/// На настольных системах улики снимают внешние программы (`ping`, `dig`,
/// `openssl`, `curl`), и в отчёт идёт их настоящий вывод. На Android таких
/// программ в системе нет, поэтому замеры делает само приложение — тем же
/// кодом, что и при проверке сайта. Оба способа описаны общим интерфейсом,
/// чтобы отчёт и текст обращения не знали разницы.
sealed class EvidenceTask {
  const EvidenceTask();

  /// К какому инструменту относится действие.
  EvidenceTool get tool;

  /// Что собирает это действие.
  String get label;

  /// Пояснение: почему может не получиться или что делать руками.
  String? get note;

  /// Строка для отчёта и интерфейса: команда или описание пробы.
  String get sourceLine;

  /// Подпись источника в отчёте: «Команда» или «Проба».
  String get sourceTitle;
}

/// Команда системной утилиты.
class DiagnosticCommand extends EvidenceTask {
  const DiagnosticCommand({
    required this.tool,
    required this.label,
    required this.executable,
    required this.arguments,
    this.note,
  });

  @override
  final EvidenceTool tool;

  @override
  final String label;

  @override
  final String? note;

  /// Имя исполняемого файла.
  final String executable;

  /// Аргументы команды.
  final List<String> arguments;

  /// Команда одной строкой — её показываем пользователю.
  String get commandLine => ([executable, ...arguments]).join(' ');

  /// Команда для копирования в терминал.
  String get copyableCommand => commandLine;

  @override
  String get sourceLine => commandLine;

  @override
  String get sourceTitle => 'Команда';
}

/// Проба, выполненная самим приложением.
///
/// На Android системных утилит нет, и запускать их неоткуда: замеры делает
/// ядро — тем же DNS-, TCP-, TLS- и HTTP-пробами, что и при проверке сайта.
class AppProbe extends EvidenceTask {
  const AppProbe({
    required this.tool,
    required this.label,
    required this.description,
    this.note,
  });

  @override
  final EvidenceTool tool;

  @override
  final String label;

  @override
  final String? note;

  /// Что именно измеряет проба — эта строка идёт в отчёт.
  final String description;

  @override
  String get sourceLine => description;

  @override
  String get sourceTitle => 'Проба';
}

/// Результат выполнения команды.
class CommandOutcome {
  const CommandOutcome({
    required this.source,
    required this.output,
    this.exitCode,
    this.error,
    this.duration,
    this.missingProgram = false,
  });

  /// Как получен вывод.
  final EvidenceSource source;

  /// Фактический вывод команды.
  final String output;

  /// Код возврата — если команда выполнялась.
  final int? exitCode;

  /// Ошибка запуска или таймаут.
  final String? error;

  /// Сколько заняла команда.
  final Duration? duration;

  /// true — программы нет в системе.
  ///
  /// Её может заменить проба приложения: тот же замер, сделанный собственными
  /// средствами.
  final bool missingProgram;

  /// Вывод пригоден для приложения к обращению.
  bool get isUsable => source.isUsable && output.trim().isNotEmpty;

  /// Пустой результат: команда ещё не выполнялась.
  static const empty = CommandOutcome(
    source: EvidenceSource.failed,
    output: '',
    error: 'Команда ещё не выполнялась',
  );
}

/// Одна улика: действие и то, что оно вернуло.
class EvidenceItem {
  const EvidenceItem({
    required this.task,
    this.outcome = CommandOutcome.empty,
  });

  /// Что выполняли: системную утилиту или пробу приложения.
  final EvidenceTask task;

  /// Что оно вернуло.
  final CommandOutcome outcome;

  /// Инструмент этой улики.
  EvidenceTool get tool => task.tool;

  /// Что собирает эта улика.
  String get label => task.label;

  /// Пояснение к улике, если есть.
  String? get note => task.note;

  /// Строка для отчёта: команда или описание пробы.
  String get sourceLine => task.sourceLine;

  /// Копия с новым результатом.
  EvidenceItem withOutcome(CommandOutcome value) => EvidenceItem(
        task: task,
        outcome: value,
      );
}

/// Внешний адрес, оператор и автономная система.
///
/// Собирается по кнопке и только с согласия пользователя: сторонний сервис
/// видит адрес, с которого пришёл запрос.
class IpInfo {
  const IpInfo({
    required this.ip,
    this.operator,
    this.asn,
    this.country,
    this.city,
    this.source,
    this.error,
  });

  /// Внешний IP-адрес.
  final String? ip;

  /// Название оператора связи.
  final String? operator;

  /// Автономная система.
  final String? asn;

  /// Страна.
  final String? country;

  /// Город.
  final String? city;

  /// Каким сервисом получены данные.
  final String? source;

  /// Ошибка, если данные собрать не удалось.
  final String? error;

  /// true — данные получены.
  bool get isOk => error == null && (ip?.isNotEmpty ?? false);

  /// true — известен хотя бы один полезный атрибут.
  bool get hasDetails =>
      (operator?.isNotEmpty ?? false) ||
      (asn?.isNotEmpty ?? false) ||
      (country?.isNotEmpty ?? false) ||
      (city?.isNotEmpty ?? false);
}

/// Домен, который не открылся при проверке списка.
///
/// Технические улики собираются для одного домена — того, который выбрал
/// пользователь. Но в обращении перечисляются все недоступные домены:
/// адресату важно видеть картину целиком, а не один пример.
class UnavailableHost {
  const UnavailableHost({required this.host, required this.reason});

  /// Домен, который не открылся.
  final String host;

  /// Что с ним случилось: «фильтрация по SNI (90%)», «не отвечает».
  final String reason;

  @override
  String toString() => '$host — $reason';
}

/// Набор улик по одному хосту.
class EvidenceBundle {
  const EvidenceBundle({
    required this.host,
    required this.collectedAt,
    this.items = const [],
    this.ipInfo,
  });

  /// Хост, к которому относятся улики.
  final String host;

  /// Когда собраны.
  final DateTime collectedAt;

  /// Собранные улики.
  final List<EvidenceItem> items;

  /// Данные о внешнем адресе — если их собрали.
  final IpInfo? ipInfo;

  /// Улики по инструменту.
  List<EvidenceItem> byTool(EvidenceTool tool) =>
      items.where((item) => item.tool == tool).toList();

  /// Есть ли хотя бы одна пригодная улика.
  bool get hasUsableOutput => items.any((item) => item.outcome.isUsable);

  /// Копия с новым результатом улики.
  EvidenceBundle replace(EvidenceItem item) {
    final next = [
      for (final existing in items)
        if (existing.tool == item.tool && existing.label == item.label)
          item
        else
          existing,
    ];
    if (!next.any((i) => i.tool == item.tool && i.label == item.label)) {
      next.add(item);
    }
    return EvidenceBundle(
      host: host,
      collectedAt: collectedAt,
      items: next,
      ipInfo: ipInfo,
    );
  }
}
