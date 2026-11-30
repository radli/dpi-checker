/// Конфигурация приложения: значения по умолчанию и правила работы.
///
/// Конфиг лежит в репозитории (`app/assets/config/default_config.json`) и
/// попадает в сборку как ресурс. Пользователю файл не показываем: у собранной
/// версии свой набор значений, а в интерфейсе редактируются только списки
/// доменов.
library;

/// Конфигурация проверки.
class CheckerConfig {
  const CheckerConfig({
    this.recommendationsEnabled = true,
    this.includeBypassAdvice = false,
    this.targets = const [],
    this.control = const [],
    this.stubMarkers = const {},
    this.dnsTimeout = const Duration(seconds: 5),
    this.tcpTimeout = const Duration(seconds: 6),
    this.tlsTimeout = const Duration(seconds: 8),
    this.httpTimeout = const Duration(seconds: 12),
    this.commandTimeout = const Duration(seconds: 15),
    this.attempts = 2,
    this.concurrency = 4,
    this.cooldown = const Duration(seconds: 300),
    this.controlDomain = 'example.com',
    this.controlUrl = 'https://example.com/',
    this.collectPing = true,
    this.collectTraceroute = true,
    this.collectIpInfo = false,
  });

  /// Показывать ли рекомендации вообще.
  final bool recommendationsEnabled;

  /// Показывать ли советы «как обойти блокировку».
  ///
  /// Выключено по умолчанию: для техподдержки передавать пользователям способы
  /// обхода небезопасно. В интерфейсе флага нет — значение приходит из конфига
  /// сборки.
  final bool includeBypassAdvice;

  /// Домены для проверки по умолчанию.
  final List<String> targets;

  /// Контрольная группа: эти домены должны открываться всегда.
  final List<String> control;

  /// Дополнительные признаки страницы-заглушки: подстрока → название.
  final Map<String, String> stubMarkers;

  final Duration dnsTimeout;
  final Duration tcpTimeout;
  final Duration tlsTimeout;
  final Duration httpTimeout;

  /// Таймаут выполнения системной команды при сборе доказательств.
  final Duration commandTimeout;

  /// Сколько попыток на один хост.
  final int attempts;

  /// Сколько хостов проверять одновременно.
  final int concurrency;

  /// Пауза между проверками, чтобы не провоцировать защиту от DDoS.
  final Duration cooldown;

  /// Контрольный домен для DNS-сравнения.
  final String controlDomain;

  /// Контрольный URL для проверки доступности сети в целом.
  final String controlUrl;

  /// Собирать ли вывод `ping` для доказательств.
  final bool collectPing;

  /// Собирать ли вывод `traceroute` для доказательств.
  final bool collectTraceroute;

  /// Собирать ли внешний IP, оператора и ASN (через сторонний сервис).
  ///
  /// Выключено по умолчанию: сторонний сервис увидит адрес пользователя.
  final bool collectIpInfo;

  /// Разбирает конфиг из JSON.
  ///
  /// Неизвестные ключи игнорируются, недостающие — берутся из значений по
  /// умолчанию. Ошибка в одном поле не должна ломать запуск приложения.
  factory CheckerConfig.fromJson(Map<String, dynamic> json) {
    final recommendations = _asMap(json['recommendations']);
    final evidence = _asMap(json['evidence']);

    return CheckerConfig(
      recommendationsEnabled: recommendations['enabled'] as bool? ?? true,
      includeBypassAdvice: recommendations['includeBypass'] as bool? ?? false,
      targets: _asStringList(json['targets']),
      control: _asStringList(json['control']),
      stubMarkers: _asMarkers(json['stubMarkers']),
      dnsTimeout: _asDuration(json['dnsTimeoutMs'], const Duration(seconds: 5)),
      tcpTimeout: _asDuration(json['tcpTimeoutMs'], const Duration(seconds: 6)),
      tlsTimeout: _asDuration(json['tlsTimeoutMs'], const Duration(seconds: 8)),
      httpTimeout:
          _asDuration(json['httpTimeoutMs'], const Duration(seconds: 12)),
      commandTimeout:
          _asDuration(json['commandTimeoutMs'], const Duration(seconds: 15)),
      attempts: _asInt(json['attempts'], 2),
      concurrency: _asInt(json['concurrency'], 4),
      cooldown: _asSeconds(json['cooldownSec'], const Duration(seconds: 300)),
      controlDomain: json['controlDomain'] as String? ?? 'example.com',
      controlUrl: json['controlUrl'] as String? ?? 'https://example.com/',
      collectPing: evidence['ping'] as bool? ?? true,
      collectTraceroute: evidence['traceroute'] as bool? ?? true,
      collectIpInfo: evidence['collectIpInfo'] as bool? ?? false,
    );
  }

  /// Конфиг в JSON — так его можно положить в assets и править руками.
  Map<String, dynamic> toJson() => {
        'recommendations': {
          'enabled': recommendationsEnabled,
          'includeBypass': includeBypassAdvice,
        },
        'targets': targets,
        'control': control,
        'stubMarkers': stubMarkers,
        'dnsTimeoutMs': dnsTimeout.inMilliseconds,
        'tcpTimeoutMs': tcpTimeout.inMilliseconds,
        'tlsTimeoutMs': tlsTimeout.inMilliseconds,
        'httpTimeoutMs': httpTimeout.inMilliseconds,
        'commandTimeoutMs': commandTimeout.inMilliseconds,
        'attempts': attempts,
        'concurrency': concurrency,
        'cooldownSec': cooldown.inSeconds,
        'controlDomain': controlDomain,
        'controlUrl': controlUrl,
        'evidence': {
          'ping': collectPing,
          'traceroute': collectTraceroute,
          'collectIpInfo': collectIpInfo,
        },
      };

  /// Копия с изменёнными полями — так редактируются списки в интерфейсе.
  CheckerConfig copyWith({
    bool? recommendationsEnabled,
    bool? includeBypassAdvice,
    List<String>? targets,
    List<String>? control,
    Map<String, String>? stubMarkers,
  }) {
    return CheckerConfig(
      recommendationsEnabled:
          recommendationsEnabled ?? this.recommendationsEnabled,
      includeBypassAdvice: includeBypassAdvice ?? this.includeBypassAdvice,
      targets: targets ?? this.targets,
      control: control ?? this.control,
      stubMarkers: stubMarkers ?? this.stubMarkers,
      dnsTimeout: dnsTimeout,
      tcpTimeout: tcpTimeout,
      tlsTimeout: tlsTimeout,
      httpTimeout: httpTimeout,
      commandTimeout: commandTimeout,
      attempts: attempts,
      concurrency: concurrency,
      cooldown: cooldown,
      controlDomain: controlDomain,
      controlUrl: controlUrl,
      collectPing: collectPing,
      collectTraceroute: collectTraceroute,
      collectIpInfo: collectIpInfo,
    );
  }
}

Map<String, dynamic> _asMap(Object? value) {
  if (value is Map<String, dynamic>) return value;
  if (value is Map) return value.cast<String, dynamic>();
  return const {};
}

List<String> _asStringList(Object? value) {
  if (value is! List) return const [];
  return [
    for (final item in value)
      if (item is String && item.trim().isNotEmpty) item.trim(),
  ];
}

/// Признаки заглушки принимаются и списком строк, и объектом «подстрока →
/// название»: список короче, но привычнее для ручной правки.
Map<String, String> _asMarkers(Object? value) {
  if (value is Map) {
    return {
      for (final entry in value.entries)
        if (entry.key is String && entry.value is String)
          (entry.key as String).toLowerCase(): entry.value as String,
    };
  }
  if (value is List) {
    return {
      for (final item in value)
        if (item is String && item.trim().isNotEmpty)
          item.trim().toLowerCase(): 'страница-заглушка',
    };
  }
  return const {};
}

Duration _asDuration(Object? milliseconds, Duration fallback) {
  if (milliseconds is int) return Duration(milliseconds: milliseconds);
  return fallback;
}

Duration _asSeconds(Object? seconds, Duration fallback) {
  if (seconds is int) return Duration(seconds: seconds);
  if (seconds is num) return Duration(milliseconds: (seconds * 1000).round());
  return fallback;
}

int _asInt(Object? value, int fallback) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  return fallback;
}
