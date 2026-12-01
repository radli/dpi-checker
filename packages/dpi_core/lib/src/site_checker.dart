/// Оркестратор проверки сайта: DNS → TCP → TLS → HTTP → вердикт.
library;

import 'config/checker_config.dart';
import 'dns/dns_analyzer.dart';
import 'dns/dns_resolver.dart';
import 'dns/doh_resolver.dart';
import 'dns/system_resolver.dart';
import 'dpi/classifier.dart';
import 'model/dns_models.dart';
import 'model/net_models.dart';
import 'net/http_probe.dart';
import 'net/tcp_probe.dart';
import 'net/tls_probe.dart';

/// Параметры проверки.
class SiteCheckOptions {
  const SiteCheckOptions({
    this.dnsTimeout = const Duration(seconds: 5),
    this.tcpTimeout = const Duration(seconds: 6),
    this.tlsTimeout = const Duration(seconds: 8),
    this.httpTimeout = const Duration(seconds: 12),
    this.dohProviders = const [
      DohProvider.tencent,
      DohProvider.cloudflare,
      DohProvider.google,
    ],
    this.publicResolvers = const [
      DnsServer(host: '77.88.8.8', label: 'Яндекс DNS (UDP)'),
      DnsServer(host: '195.46.39.39', label: 'Яндекс DNS 2 (UDP)'),
      DnsServer(host: '8.8.8.8', label: 'Google (UDP)'),
      DnsServer(host: '1.1.1.1', label: 'Cloudflare (UDP)'),
    ],
    this.controlUrl = 'https://example.com/',
    this.controlDomain = 'example.com',
    this.maxAddresses = 3,
    this.probeControl = true,
    this.blockPageMarkers = defaultBlockPageMarkers,
  });

  /// Параметры из конфига сборки.
  factory SiteCheckOptions.fromConfig(CheckerConfig config) {
    return SiteCheckOptions(
      dnsTimeout: config.dnsTimeout,
      tcpTimeout: config.tcpTimeout,
      tlsTimeout: config.tlsTimeout,
      httpTimeout: config.httpTimeout,
      controlUrl: config.controlUrl,
      controlDomain: config.controlDomain,
      blockPageMarkers: {
        ...defaultBlockPageMarkers,
        ...config.stubMarkers,
      },
    );
  }

  final Duration dnsTimeout;
  final Duration tcpTimeout;
  final Duration tlsTimeout;
  final Duration httpTimeout;

  /// Эталонные DoH-резолверы: пробуем по очереди, годен первый ответивший.
  ///
  /// Яндекс стоит первым: Cloudflare и Google в ряде стран заблокированы.
  final List<DohProvider> dohProviders;

  /// Публичные резолверы, ответы которых сравниваем с системным.
  ///
  /// Обращаемся к ним по IP, поэтому резолвинг имён не нужен — это важно,
  /// когда системный DNS не работает вовсе.
  final List<DnsServer> publicResolvers;

  /// Контрольный сайт: если он открывается, а цель — нет, значит дело в цели.
  final String controlUrl;

  /// Контрольный домен для DNS-проверки: если резолвится он, а цель — нет,
  /// значит блокируют именно это имя.
  final String controlDomain;

  /// Сколько адресов проверяем.
  final int maxAddresses;

  /// Проверять ли контрольный сайт.
  final bool probeControl;

  /// Признаки страницы-заглушки: подстрока → название.
  final Map<String, String> blockPageMarkers;
}

/// Результат резолвинга через локальный DNS пользователя.
class LocalResolution {
  const LocalResolution({required this.system, required this.direct});

  /// Ответ системного резолвера ОС (то же, что использует браузер).
  final SystemResolution system;

  /// Прямой ответ DNS-сервера из конфигурации системы — в нём есть rcode и TTL.
  final DnsResponse? direct;

  /// Адреса, которые удалось получить.
  List<String> get addresses {
    if (system.addresses.isNotEmpty) return system.addresses;
    return direct?.uniqueAddresses ?? const <String>[];
  }

  /// Резолвер ответил «такого домена нет» — определённый отказ.
  bool get definitiveNegative =>
      direct != null &&
      direct!.error == null &&
      direct!.uniqueAddresses.isEmpty;

  /// Резолвер не ответил вовсе: нет сети, закрыт порт 53, сломан Private DNS.
  bool get failed => addresses.isEmpty && !definitiveNegative;

  /// Текст ошибки резолвера, если она была.
  String? get error => direct?.error ?? system.error;
}

/// Проверяет доступность сайта и объясняет, что мешает.
class SiteChecker {
  const SiteChecker({
    this.options = const SiteCheckOptions(),
    this.analyzer = const DnsAnalyzer(),
    this.classifier = const DpiClassifier(),
  });

  final SiteCheckOptions options;
  final DnsAnalyzer analyzer;
  final DpiClassifier classifier;

  /// Выполняет полную проверку [input] (домен или URL).
  ///
  /// [onProgress] вызывается при начале и завершении каждого этапа — чтобы
  /// интерфейс мог показывать прогресс вживую.
  Future<SiteCheckResult> check(
    String input, {
    void Function(ProbeStage stage, bool done)? onProgress,
  }) async {
    final uri = _parse(input);
    final host = uri.host;
    final port = uri.hasPort ? uri.port : (uri.scheme == 'http' ? 80 : 443);
    final stages = <StageResult>[];

    // ── DNS ───────────────────────────────────────────────────────────────
    onProgress?.call(ProbeStage.dns, false);
    final dnsWatch = Stopwatch()..start();

    // 1. Локальный DNS пользователя — основной сигнал: и системный резолвер
    //    ОС, и сам DNS-сервер из конфигурации системы.
    final local = await _resolveViaLocalDns(host);

    // 2. Контрольный домен — тем же путём. Так отличаем «сломана работа DNS
    //    целиком» от «заблокирован именно этот домен».
    final LocalResolution? control = options.probeControl
        ? await _resolveViaLocalDns(options.controlDomain)
        : null;

    // 3. Эталон: DoH и публичные UDP-резолверы параллельно. UDP работает даже
    //    тогда, когда имя резолвера разрешить нечем.
    final dohResults = await Future.wait(
      options.dohProviders.map((p) => _safeDoh(p, host)),
    );
    final udpResults = await Future.wait(
      options.publicResolvers.map((s) => _safeQuery(s, host)),
    );

    final resolverResponses = <String, DnsResponse>{};
    resolverResponses['Система'] = _localResponse(local, host);
    for (var i = 0; i < udpResults.length; i++) {
      final r = udpResults[i];
      if (r != null) {
        resolverResponses[options.publicResolvers[i].label ??
            options.publicResolvers[i].host] = r;
      }
    }
    for (var i = 0; i < dohResults.length; i++) {
      resolverResponses['${options.dohProviders[i].label} (DoH)'] =
          dohResults[i];
    }

    // Эталон — тот, кто ответил: сперва DoH (его не подменить), затем UDP.
    final reference = _pickReference(dohResults, udpResults);

    final comparison = analyzer.analyze(
      responses: resolverResponses,
      reference: reference,
      systemKey: 'Система',
    );
    dnsWatch.stop();

    // Адреса для дальнейших проб: сначала то, что дал локальный DNS.
    final dnsAddresses = local.addresses.isNotEmpty
        ? local.addresses
        : (reference?.uniqueAddresses ?? const <String>[]);

    stages.add(
      StageResult(
        stage: ProbeStage.dns,
        ok: local.addresses.isNotEmpty,
        duration: dnsWatch.elapsed,
        detail: _dnsDetail(local, dnsAddresses),
        error: _dnsError(local),
      ),
    );

    onProgress?.call(ProbeStage.dns, true);

    // ── TCP ───────────────────────────────────────────────────────────────
    onProgress?.call(ProbeStage.tcp, false);
    final tcpWatch = Stopwatch()..start();
    final targets = dnsAddresses.take(options.maxAddresses).toList();
    final tcpResults = <TcpResult>[];
    if (targets.isNotEmpty) {
      tcpResults.addAll(
        await Future.wait(
          targets.map((ip) => probeTcp(ip, port, timeout: options.tcpTimeout)),
        ),
      );
    }
    tcpWatch.stop();

    final connected = tcpResults.where((r) => r.isConnected).toList();
    stages.add(
      StageResult(
        stage: ProbeStage.tcp,
        ok: connected.isNotEmpty,
        duration: tcpWatch.elapsed,
        detail: connected.isNotEmpty
            ? 'Соединение установлено с ${connected.map((r) => r.host).join(', ')}'
            : null,
        error: connected.isEmpty && tcpResults.isNotEmpty
            ? 'Соединение не устанавливается'
            : null,
      ),
    );

    onProgress?.call(ProbeStage.tcp, true);

    // ── TLS ───────────────────────────────────────────────────────────────
    onProgress?.call(ProbeStage.tls, false);
    final tlsWatch = Stopwatch()..start();
    final tlsResults = <TlsResult>[];
    for (final conn in connected) {
      tlsResults.add(
        await probeTls(
          conn.host,
          port,
          host: host,
          sniMode: SniMode.real,
          timeout: options.tlsTimeout,
        ),
      );
    }

    // Дифференциальные пробы: если настоящее имя не прошло — проверяем,
    // пропустит ли фильтр подменённое имя или handshake вовсе без имени.
    //
    // Обе пробы выполняются всегда: «случайное имя» показывает, что фильтр
    // смотрит на конкретное доменное имя, а «без имени» — что соединение
    // в принципе проходит. Вместе они и есть доказательство фильтрации по
    // имени, а не по адресу.
    final realOk = tlsResults.any((r) => r.success);
    if (!realOk && connected.isNotEmpty) {
      final ip = connected.first.host;
      tlsResults.add(
        await probeTls(
          ip,
          port,
          host: host,
          sniMode: SniMode.random,
          timeout: options.tlsTimeout,
        ),
      );
      tlsResults.add(
        await probeTls(
          ip,
          port,
          host: host,
          sniMode: SniMode.none,
          timeout: options.tlsTimeout,
        ),
      );
    }
    tlsWatch.stop();

    final tlsOk = tlsResults.any((r) => r.success && r.sniMode == SniMode.real);
    final tlsReal = tlsResults.where((r) => r.sniMode == SniMode.real).toList();
    stages.add(
      StageResult(
        stage: ProbeStage.tls,
        ok: tlsOk,
        duration: tlsWatch.elapsed,
        detail: tlsOk
            ? 'Сертификат: ${tlsReal.first.issuer ?? "—"}'
            : (tlsResults.isEmpty ? null : 'Рукопожатие не завершено'),
        error: tlsOk ? null : 'TLS-рукопожатие не прошло',
      ),
    );

    onProgress?.call(ProbeStage.tls, true);

    // ── Контрольный сайт ─────────────────────────────────────────────────
    bool? controlReachable;
    if (options.probeControl) {
      final controlHttp = await probeHttp(
        options.controlUrl,
        timeout: const Duration(seconds: 8),
        blockPageMarkers: options.blockPageMarkers,
      );
      controlReachable = controlHttp.statusCode != null;
    }

    // ── HTTP ──────────────────────────────────────────────────────────────
    onProgress?.call(ProbeStage.http, false);
    HttpResult? httpResult;
    if (tlsOk || connected.isNotEmpty) {
      httpResult = await probeHttp(
        uri.toString(),
        timeout: options.httpTimeout,
        blockPageMarkers: options.blockPageMarkers,
      );
      final ok = httpResult.statusCode != null &&
          httpResult.statusCode! < 400 &&
          httpResult.blockPageMarker == null;
      stages.add(
        StageResult(
          stage: ProbeStage.http,
          ok: ok,
          duration: httpResult.totalTime,
          detail: httpResult.statusCode != null
              ? 'HTTP ${httpResult.statusCode}${httpResult.blockPageMarker != null ? " — ${httpResult.blockPageMarker}" : ""}'
              : null,
          error: httpResult.error,
        ),
      );
    } else {
      stages.add(
        const StageResult(
          stage: ProbeStage.http,
          ok: false,
          detail: 'Не выполнялась: нет работающего соединения',
        ),
      );
    }

    onProgress?.call(ProbeStage.http, true);

    // ── Вердикт ───────────────────────────────────────────────────────────
    final verdict = classifier.classify(
      dnsAnomalies: comparison.anomalies,
      systemAddresses: local.addresses,
      referenceAddresses: reference?.uniqueAddresses ?? const [],
      tcpResults: tcpResults,
      tlsResults: tlsResults,
      httpResult: httpResult,
      controlReachable: controlReachable,
      controlResolved: control?.addresses.isNotEmpty,
      localResolutionFailed: local.failed,
      usedReferenceAddresses:
          local.addresses.isEmpty && dnsAddresses.isNotEmpty,
      host: host,
      controlHost: options.controlDomain,
    );

    return SiteCheckResult(
      url: uri.toString(),
      host: host,
      checkedAt: DateTime.now(),
      resolvedAddresses: targets,
      systemAddresses: local.addresses,
      referenceAddresses: reference?.uniqueAddresses ?? const [],
      dnsComparison: comparison,
      stages: stages,
      tlsResults: tlsResults,
      httpResult: httpResult,
      controlReachable: controlReachable,
      controlResolved: control?.addresses.isNotEmpty,
      verdict: verdict,
    );
  }

  /// Резолвит имя через локальный DNS: системный резолвер ОС и, если нашли,
  /// прямой опрос DNS-сервера из конфигурации системы.
  Future<LocalResolution> _resolveViaLocalDns(String host) async {
    final system = await resolveWithSystem(host, timeout: options.dnsTimeout);

    DnsResponse? direct;
    final servers = await readLocalDnsServers();
    if (servers.isNotEmpty) {
      direct = await _safeQuery(
        DnsServer(
          host: servers.first,
          label: 'Локальный DNS',
          isSystem: true,
        ),
        host,
      );
    }

    return LocalResolution(system: system, direct: direct);
  }

  /// Собирает ответ «Система» для анализатора.
  ///
  /// Прямой ответ локального DNS предпочтительнее: в нём есть rcode (NXDOMAIN
  /// или SERVFAIL) и TTL, а ответ системного резолвера ОС различает только
  /// «есть адреса» и «не разобралось».
  DnsResponse _localResponse(LocalResolution local, String host) {
    final direct = local.direct;
    if (direct != null) return direct;

    return DnsResponse(
      server: 'Система',
      transport: DnsTransport.udp,
      rcode: local.addresses.isEmpty ? DnsRcode.nameError : DnsRcode.noError,
      answers: [
        for (final a in local.addresses)
          DnsRecord(name: host, type: DnsType.a, ttl: 0, address: a),
      ],
      cnameChain: const [],
      questions: [DnsQuestion(name: host, type: DnsType.a)],
      error: local.error,
    );
  }

  /// Выбирает эталон: сперва DoH (его не подменить), затем UDP-резолверы.
  ///
  /// Если не ответил никто — отдаём первую ошибку, чтобы было видно причину.
  DnsResponse? _pickReference(
    List<DnsResponse?> doh,
    List<DnsResponse?> udp,
  ) {
    final all = [...doh, ...udp];
    for (final r in all) {
      if (r != null && r.error == null && r.uniqueAddresses.isNotEmpty) {
        return r;
      }
    }
    for (final r in all) {
      if (r != null && r.error != null) return r;
    }
    return null;
  }

  String _dnsDetail(LocalResolution local, List<String> fallbackAddresses) {
    if (local.addresses.isNotEmpty) {
      return 'Адреса: ${local.addresses.join(', ')}';
    }
    if (local.definitiveNegative) {
      return 'Локальный DNS: домен не найден (NXDOMAIN)';
    }
    if (local.failed) {
      return 'Системный DNS не вернул адрес: '
          '${local.error ?? "нет связи с DNS"}';
    }
    if (fallbackAddresses.isNotEmpty) {
      return 'Адреса эталона: ${fallbackAddresses.join(', ')}';
    }
    return 'Адреса не получены';
  }

  String? _dnsError(LocalResolution local) {
    if (local.addresses.isNotEmpty) return null;
    if (local.definitiveNegative) return 'NXDOMAIN';
    return local.error;
  }

  Future<DnsResponse> _safeDoh(DohProvider provider, String host) async {
    try {
      return await queryDoh(provider, host, timeout: options.dnsTimeout);
    } catch (e) {
      return DnsResponse(
        server: '${provider.label} (DoH)',
        transport: DnsTransport.doh,
        rcode: DnsRcode.serverFailure,
        answers: const [],
        cnameChain: const [],
        questions: const [],
        error: '$e',
      );
    }
  }

  Future<DnsResponse?> _safeQuery(DnsServer server, String host) async {
    try {
      return await queryDnsServer(server, host, timeout: options.dnsTimeout);
    } catch (_) {
      return null;
    }
  }

  Uri _parse(String input) {
    var text = input.trim();
    if (text.isEmpty) throw ArgumentError('Пустой адрес');
    if (!text.contains('://')) text = 'https://$text';
    final uri = Uri.tryParse(text);
    if (uri == null || uri.host.isEmpty) {
      throw ArgumentError('Не удалось разобрать адрес: $input');
    }
    return uri;
  }
}
