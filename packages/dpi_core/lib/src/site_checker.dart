/// Оркестратор проверки сайта: DNS → TCP → TLS → HTTP → вердикт.
library;

import 'dart:async';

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
    this.dohProvider = DohProvider.cloudflare,
    this.publicResolvers = const [
      DnsServer(host: '1.1.1.1', label: 'Cloudflare (UDP)'),
      DnsServer(host: '8.8.8.8', label: 'Google (UDP)'),
    ],
    this.controlUrl = 'https://example.com/',
    this.maxAddresses = 3,
    this.probeControl = true,
  });

  final Duration dnsTimeout;
  final Duration tcpTimeout;
  final Duration tlsTimeout;
  final Duration httpTimeout;
  final DohProvider dohProvider;

  /// Публичные резолверы, ответы которых сравниваем с системным.
  final List<DnsServer> publicResolvers;

  /// Контрольный сайт: если он открывается, а цель — нет, значит дело в цели.
  final String controlUrl;

  /// Сколько адресов проверяем.
  final int maxAddresses;

  /// Проверять ли контрольный сайт.
  final bool probeControl;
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
    final system = await resolveWithSystem(host, timeout: options.dnsTimeout);
    final doh = await _safeDoh(host);

    final resolverResponses = <String, DnsResponse>{};
    final localServers = system.localServers;

    // Локальный резолвер опрашиваем самим клиентом — так получаем TTL и rcode.
    String? systemKey;
    if (localServers.isNotEmpty) {
      final local = await _safeQuery(
        DnsServer(
            host: localServers.first, label: 'Локальный DNS', isSystem: true),
        host,
      );
      if (local != null) {
        resolverResponses['Система'] = local;
        systemKey = 'Система';
      }
    }
    if (systemKey == null) {
      resolverResponses['Система'] = _synthesizeSystem(host, system);
      systemKey = 'Система';
    }

    final publicResults = await Future.wait(
      options.publicResolvers.map(
        (s) => _safeQuery(s, host),
      ),
    );
    for (var i = 0; i < publicResults.length; i++) {
      final r = publicResults[i];
      if (r != null) {
        resolverResponses[options.publicResolvers[i].label ??
            options.publicResolvers[i].host] = r;
      }
    }

    final comparison = analyzer.analyze(
      responses: resolverResponses,
      reference: doh,
      systemKey: systemKey,
    );
    dnsWatch.stop();

    final dnsAddresses = system.addresses.isNotEmpty
        ? system.addresses
        : (doh?.uniqueAddresses ?? const <String>[]);
    final blockedByDns = dnsAddresses.isEmpty;

    stages.add(
      StageResult(
        stage: ProbeStage.dns,
        ok: !blockedByDns,
        duration: dnsWatch.elapsed,
        detail: blockedByDns
            ? 'Домен не резолвится'
            : 'Адреса: ${dnsAddresses.join(', ')}',
        error: blockedByDns ? 'NXDOMAIN или пустой ответ' : null,
      ),
    );

    onProgress?.call(ProbeStage.dns, true);

    // ── TCP ───────────────────────────────────────────────────────────────
    onProgress?.call(ProbeStage.tcp, false);
    final tcpWatch = Stopwatch()..start();
    final targets = dnsAddresses.take(options.maxAddresses).toList();
    final tcpResults = <TcpResult>[];
    if (!blockedByDns) {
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
    // пропустит ли фильтр подменённое имя или handshake без SNI.
    final realOk = tlsResults.any((r) => r.success);
    if (!realOk && connected.isNotEmpty) {
      final ip = connected.first.host;
      final random = await probeTls(
        ip,
        port,
        host: host,
        sniMode: SniMode.random,
        timeout: options.tlsTimeout,
      );
      tlsResults.add(random);
      if (!random.success) {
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
      final control = await probeHttp(
        options.controlUrl,
        timeout: const Duration(seconds: 8),
      );
      controlReachable = control.statusCode != null;
    }

    // ── HTTP ──────────────────────────────────────────────────────────────
    onProgress?.call(ProbeStage.http, false);
    HttpResult? httpResult;
    if (tlsOk || connected.isNotEmpty) {
      httpResult =
          await probeHttp(uri.toString(), timeout: options.httpTimeout);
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
      systemAddresses: system.addresses,
      referenceAddresses: doh?.uniqueAddresses ?? const [],
      tcpResults: tcpResults,
      tlsResults: tlsResults,
      httpResult: httpResult,
      controlReachable: controlReachable,
      host: host,
    );

    return SiteCheckResult(
      url: uri.toString(),
      host: host,
      checkedAt: DateTime.now(),
      resolvedAddresses: targets,
      systemAddresses: system.addresses,
      referenceAddresses: doh?.uniqueAddresses ?? const [],
      dnsComparison: comparison,
      stages: stages,
      tlsResults: tlsResults,
      httpResult: httpResult,
      controlReachable: controlReachable,
      verdict: verdict,
    );
  }

  Future<DnsResponse?> _safeDoh(String host) async {
    try {
      return await queryDoh(options.dohProvider, host,
          timeout: options.dnsTimeout);
    } catch (e) {
      return DnsResponse(
        server: '${options.dohProvider.label} (DoH)',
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

  DnsResponse _synthesizeSystem(String host, SystemResolution system) {
    return DnsResponse(
      server: 'Система',
      transport: DnsTransport.udp,
      rcode: system.isEmpty ? DnsRcode.nameError : DnsRcode.noError,
      answers: [
        for (final a in system.addresses)
          DnsRecord(name: host, type: DnsType.a, ttl: 0, address: a),
      ],
      cnameChain: const [],
      questions: [DnsQuestion(name: host, type: DnsType.a)],
      error: system.error,
    );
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
