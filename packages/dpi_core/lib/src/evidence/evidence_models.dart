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

  /// TLS-рукопожатие с настоящим и с нейтральным SNI.
  tls('tls', 'TLS/SNI'),

  /// HTTP-запрос через системный DNS и через адрес из эталона.
  curl('curl', 'HTTP (curl)');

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

/// Команда, которую нужно выполнить для сбора улики.
class DiagnosticCommand {
  const DiagnosticCommand({
    required this.tool,
    required this.label,
    required this.executable,
    required this.arguments,
    this.note,
  });

  /// К какому инструменту относится команда.
  final EvidenceTool tool;

  /// Что собирает эта команда.
  final String label;

  /// Имя исполняемого файла.
  final String executable;

  /// Аргументы команды.
  final List<String> arguments;

  /// Пояснение: почему команда может не выполниться или что делать руками.
  final String? note;

  /// Команда одной строкой — её показываем пользователю.
  String get commandLine => ([executable, ...arguments]).join(' ');

  /// Команда для копирования в терминал.
  String get copyableCommand => commandLine;
}

/// Результат выполнения команды.
class CommandOutcome {
  const CommandOutcome({
    required this.source,
    required this.output,
    this.exitCode,
    this.error,
    this.duration,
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

  /// Вывод пригоден для приложения к обращению.
  bool get isUsable => source.isUsable && output.trim().isNotEmpty;

  /// Пустой результат: команда ещё не выполнялась.
  static const empty = CommandOutcome(
    source: EvidenceSource.failed,
    output: '',
    error: 'Команда ещё не выполнялась',
  );
}

/// Одна улика: команда и то, что она вернула.
class EvidenceItem {
  const EvidenceItem({
    required this.command,
    this.outcome = CommandOutcome.empty,
  });

  /// Команда, которую выполняли.
  final DiagnosticCommand command;

  /// Что она вернула.
  final CommandOutcome outcome;

  /// Инструмент этой улики.
  EvidenceTool get tool => command.tool;

  /// Копия с новым результатом.
  EvidenceItem withOutcome(CommandOutcome value) => EvidenceItem(
        command: command,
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
        if (existing.tool == item.tool &&
            existing.command.label == item.command.label)
          item
        else
          existing,
    ];
    if (!next.any(
        (i) => i.tool == item.tool && i.command.label == item.command.label)) {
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
