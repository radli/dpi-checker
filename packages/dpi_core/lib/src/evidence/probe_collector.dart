/// Сбор улик собственными пробами приложения.
///
/// На Android системных утилит нет: `ping`, `traceroute`, `nslookup`,
/// `openssl` и `curl` в системе отсутствуют и запустить их неоткуда.
/// Поэтому на телефоне замеры делает само приложение — теми же пробами, что и
/// при проверке сайта: DNS, TCP, TLS с разными SNI и HTTP.
///
/// Отличие от настольного сбора одно: ICMP-ping и трассировка требуют
/// прав root, поэтому вместо них приложение меряет задержку установления
/// TCP-соединения. В отчёте это указано прямо — иначе адресат решит, что
/// ping был, а трассировка не удалась.
library;

import 'dart:async';

import '../dns/dns_resolver.dart';
import '../dns/system_resolver.dart';
import '../model/dns_models.dart';
import '../model/net_models.dart';
import '../net/http_probe.dart';
import '../net/tcp_probe.dart';
import '../net/tls_hello.dart';
import '../net/tls_probe.dart';
import 'evidence_models.dart';

/// Собирает улики пробами самого приложения.
///
/// Не зависит от внешних программ, поэтому работает на любой платформе,
/// где доступны обычные сокеты.
class ProbeEvidenceCollector {
  const ProbeEvidenceCollector({
    this.timeout = const Duration(seconds: 15),
    this.publicResolver = const DnsServer(
      host: '1.1.1.1',
      label: 'Cloudflare (UDP)',
    ),
  });

  /// Таймаут одной пробы.
  final Duration timeout;

  /// Публичный резолвер для сравнения с системным.
  final DnsServer publicResolver;

  /// Собирает все доступные улики по хосту [host].
  ///
  /// [referenceAddress] — адрес, который вернул эталонный резолвер. Если он
  /// известен, TCP- и TLS-пробы идут именно к нему: так видно, что сайт
  /// доступен по настоящему адресу, а недоступность вызвана подменой DNS.
  Future<EvidenceBundle> collect(
    String host, {
    String? referenceAddress,
    DateTime? collectedAt,
    void Function(EvidenceTool tool, bool done)? onProgress,
  }) async {
    final session = _ProbeSession(
      host: host,
      referenceAddress: referenceAddress,
      timeout: timeout,
      publicResolver: publicResolver,
    );

    final items = <EvidenceItem>[];
    for (final tool in const [
      EvidenceTool.dns,
      EvidenceTool.tcp,
      EvidenceTool.tls,
      EvidenceTool.http,
    ]) {
      onProgress?.call(tool, false);
      items.addAll(await session.collectTool(tool));
      onProgress?.call(tool, true);
    }

    return EvidenceBundle(
      host: host,
      collectedAt: collectedAt ?? DateTime.now(),
      items: items,
    );
  }

  /// Собирает улики только по одному инструменту [tool].
  ///
  /// Нужно, чтобы подставить пробы вместо системной утилиты, которой на
  /// машине нет: вместо недоступного `dig` приложение снимает тот же DNS
  /// своими силами.
  Future<List<EvidenceItem>> collectTool(
    EvidenceTool tool,
    String host, {
    String? referenceAddress,
  }) async {
    final session = _ProbeSession(
      host: host,
      referenceAddress: referenceAddress,
      timeout: timeout,
      publicResolver: publicResolver,
    );
    return session.collectTool(tool);
  }
}

/// Один заход сбора: помнит хост и то, что уже узнал про DNS.
///
/// DNS нужен почти всем пробам: без адреса нельзя ни подключиться, ни
/// поздороваться по TLS. Поэтому резолвим один раз и переиспользуем.
class _ProbeSession {
  _ProbeSession({
    required this.host,
    required this.timeout,
    required this.publicResolver,
    this.referenceAddress,
  });

  /// Домен, который проверяем.
  final String host;

  /// Таймаут одной пробы.
  final Duration timeout;

  /// Публичный резолвер.
  final DnsServer publicResolver;

  /// Адрес из эталонного резолвера, если он известен.
  final String? referenceAddress;

  List<String>? _systemAddresses;
  List<String>? _publicAddresses;

  /// Улики по инструменту [tool].
  Future<List<EvidenceItem>> collectTool(EvidenceTool tool) async {
    switch (tool) {
      case EvidenceTool.dns:
        return [await _systemDns(), await _publicDns()];
      case EvidenceTool.tcp:
      case EvidenceTool.ping:
        final address = await _address();
        if (address == null) return const [];
        return [await _tcp(address)];
      case EvidenceTool.tls:
        final address = await _address();
        if (address == null) return const [];
        return [await _tlsReal(address), await _tlsWithoutSni(address)];
      case EvidenceTool.http:
        return [await _http()];
      case EvidenceTool.traceroute:
        // Трассировка требует управления TTL в сыром сокете — на телефоне
        // это возможно только с правами root. Подменять её нечем.
        return const [];
    }
  }

  /// Системный резолвер: то, что видит браузер на этой машине.
  Future<EvidenceItem> _systemDns() async {
    final sw = Stopwatch()..start();
    final resolution = await resolveWithSystem(host, timeout: timeout);
    sw.stop();
    _systemAddresses = resolution.addresses;

    final output = <String>[];
    if (resolution.addresses.isEmpty) {
      output.add('Системный резолвер не вернул адрес для $host.');
      if (resolution.error != null) {
        output.add('Ошибка: ${resolution.error}');
      }
    } else {
      output.add('Домен: $host');
      output.add('Адреса: ${resolution.addresses.join(', ')}');
    }
    output.add('Время ответа: ${_ms(sw.elapsed)}');

    return EvidenceItem(
      task: const AppProbe(
        tool: EvidenceTool.dns,
        label: 'DNS (системный резолвер)',
        description: 'Разрешение имени системным резолвером устройства',
      ),
      outcome: CommandOutcome(
        source: EvidenceSource.automatic,
        output: output.join('\n'),
        duration: sw.elapsed,
      ),
    );
  }

  /// Публичный резолвер: с чем сравниваем системный ответ.
  Future<EvidenceItem> _publicDns() async {
    final sw = Stopwatch()..start();
    DnsResponse? response;
    String? error;
    try {
      response = await queryDnsServer(publicResolver, host, timeout: timeout);
      if (response.error != null) error = response.error;
    } on DnsProbeException catch (e) {
      error = e.message;
    }
    sw.stop();
    _publicAddresses = response?.uniqueAddresses ?? const [];

    final output = <String>[];
    if (response == null) {
      output.add('Публичный резолвер ${publicResolver.host} не ответил.');
      if (error != null) output.add('Ошибка: $error');
    } else {
      output.add('Домен: $host');
      output.add('Резолвер: ${publicResolver.displayName}');
      output.add('Код ответа: ${DnsRcode.name(response.rcode)}');
      final addresses = response.uniqueAddresses;
      output.add('Адреса: ${addresses.isEmpty ? 'нет' : addresses.join(', ')}');
      if (response.ttl != null) output.add('TTL: ${response.ttl}');
      if (response.cnameChain.isNotEmpty) {
        output.add('Цепочка CNAME: ${response.cnameChain.join(' → ')}');
      }
      if (response.error != null) output.add('Ошибка: ${response.error}');
      output.add('Время ответа: ${_ms(sw.elapsed)}');
    }

    return EvidenceItem(
      task: const AppProbe(
        tool: EvidenceTool.dns,
        label: 'DNS (публичный резолвер 1.1.1.1)',
        description: 'Разрешение имени публичным резолвером по UDP',
      ),
      outcome: CommandOutcome(
        source: error == null && response != null
            ? EvidenceSource.automatic
            : EvidenceSource.failed,
        output: output.join('\n'),
        error: error,
        duration: sw.elapsed,
      ),
    );
  }

  /// TCP-соединение до узла: заменяет ICMP-ping.
  Future<EvidenceItem> _tcp(String address) async {
    final result = await probeTcp(address, 443, timeout: timeout);

    final output = <String>[
      'Адрес: $address:443',
      switch (result.outcome) {
        TcpOutcome.connected => 'Соединение установлено.',
        TcpOutcome.refused => 'Соединение отклонено (RST).',
        TcpOutcome.timeout => 'Соединение не установлено: таймаут.',
        TcpOutcome.error => 'Соединение не установлено: ошибка сети.',
      },
      'Задержка: ${_ms(result.latency ?? Duration.zero)}',
    ];
    if (result.error != null) output.add('Ошибка: ${result.error}');
    if (result.resetImmediately) {
      output.add('Признак: соединение принято и сразу сброшено — '
          'характерно для инъекции RST.');
    }

    return EvidenceItem(
      task: const AppProbe(
        tool: EvidenceTool.tcp,
        label: 'TCP-соединение (замена ping)',
        description: 'Установление TCP-соединения до узла и задержка',
        note: 'ICMP-ping требует прав root и на телефоне недоступен, поэтому '
            'задержка измерена по установлению TCP-соединения.',
      ),
      outcome: CommandOutcome(
        source: EvidenceSource.automatic,
        output: output.join('\n'),
        duration: result.latency,
      ),
    );
  }

  /// TLS-рукопожатие с настоящим именем домена.
  Future<EvidenceItem> _tlsReal(String address) async {
    final result = await probeTls(
      address,
      443,
      host: host,
      sniMode: SniMode.real,
      timeout: timeout,
    );

    final output = <String>[
      'Адрес: $address:443',
      'SNI: $host',
    ];
    if (result.success) {
      output.add(
        'Рукопожатие завершено за ${_ms(result.handshakeTime ?? Duration.zero)}',
      );
      if (result.subject != null) output.add('Subject: ${result.subject}');
      if (result.issuer != null) output.add('Issuer: ${result.issuer}');
      if (result.validFrom != null && result.validTo != null) {
        output.add('Действителен: ${_date(result.validFrom!)} — '
            '${_date(result.validTo!)}');
      }
    } else {
      output.add('Рукопожатие не завершено.');
      if (result.error != null) output.add('Ошибка: ${result.error}');
      if (result.errorKind != null) {
        output.add('Тип ошибки: ${_tlsErrorKind(result.errorKind!)}');
      }
    }

    return EvidenceItem(
      task: const AppProbe(
        tool: EvidenceTool.tls,
        label: 'TLS/SNI (настоящее имя)',
        description: 'TLS-рукопожатие с настоящим именем домена в SNI',
        note: 'Если рукопожатие с настоящим именем не проходит, а без имени — '
            'проходит, значит фильтруют именно по имени домена.',
      ),
      outcome: CommandOutcome(
        source: EvidenceSource.automatic,
        output: output.join('\n'),
        duration: result.handshakeTime,
      ),
    );
  }

  /// TLS-рукопожатие вовсе без SNI.
  ///
  /// Самая честная проба: имени в ClientHello нет, поэтому фильтр, смотрящий
  /// на SNI, отреагировать на него не может.
  Future<EvidenceItem> _tlsWithoutSni(String address) async {
    final result = await probeWithoutSni(address, 443, timeout: timeout);

    final output = <String>[
      'Адрес: $address:443',
      'SNI: отсутствует (ClientHello собран вручную)',
      'Ответ сервера: ${result.summary}',
      if (result.elapsed != null) 'Время ответа: ${_ms(result.elapsed!)}',
    ];

    return EvidenceItem(
      task: const AppProbe(
        tool: EvidenceTool.tls,
        label: 'TLS/SNI (без имени)',
        description: 'TLS-рукопожатие без SNI: проверяем путь до сервера',
      ),
      outcome: CommandOutcome(
        source: EvidenceSource.automatic,
        output: output.join('\n'),
        duration: result.elapsed,
      ),
    );
  }

  /// HTTP-запрос через системный DNS.
  Future<EvidenceItem> _http() async {
    final result = await probeHttp('https://$host/', timeout: timeout);

    final output = <String>['URL: https://$host/'];
    if (result.statusCode != null) {
      output.add('Код ответа: ${result.statusCode}');
    } else {
      output.add('Ответ не получен.');
    }
    if (result.finalUrl != null && result.finalUrl != 'https://$host/') {
      output.add('Итоговый URL: ${result.finalUrl}');
    }
    if (result.redirects.isNotEmpty) {
      output.add('Редиректы: ${result.redirects.join(' → ')}');
    }
    if (result.timeToFirstByte != null) {
      output.add('Время до первого байта: ${_ms(result.timeToFirstByte!)}');
    }
    if (result.blockPageMarker != null) {
      output.add('Признак блокировки: ${result.blockPageMarker}');
    }
    if (result.error != null) output.add('Ошибка: ${result.error}');

    return EvidenceItem(
      task: const AppProbe(
        tool: EvidenceTool.http,
        label: 'HTTP-запрос',
        description: 'HTTP-запрос к сайту через системный DNS',
      ),
      outcome: CommandOutcome(
        source: EvidenceSource.automatic,
        output: output.join('\n'),
        duration: result.totalTime,
      ),
    );
  }

  /// Адрес, к которому идём в TCP- и TLS-пробах.
  ///
  /// Приоритет у настоящего адреса из публичного резолвера: если системный
  /// DNS отвечает подменой, подключение к подменённому адресу ничего не
  /// доказывает. Адрес из эталона (если он известен) — надёжнее обоих.
  Future<String?> _address() async {
    final reference = referenceAddress;
    if (reference != null && reference.isNotEmpty) return reference;

    final public = _publicAddresses ??= await _resolvePublic();
    if (public.isNotEmpty) return public.first;

    final system = _systemAddresses ??= await _resolveSystem();
    if (system.isNotEmpty) return system.first;

    return null;
  }

  /// Адреса из публичного резолвера.
  Future<List<String>> _resolvePublic() async {
    try {
      final response = await queryDnsServer(
        publicResolver,
        host,
        timeout: timeout,
      );
      return response.uniqueAddresses;
    } on DnsProbeException {
      return const [];
    }
  }

  /// Адреса из системного резолвера.
  Future<List<String>> _resolveSystem() async {
    final resolution = await resolveWithSystem(host, timeout: timeout);
    return resolution.addresses;
  }

  /// Человекочитаемое описание типа ошибки TLS.
  String _tlsErrorKind(TlsErrorKind kind) {
    switch (kind) {
      case TlsErrorKind.handshakeFailed:
        return 'рукопожатие не завершено';
      case TlsErrorKind.connectionReset:
        return 'соединение сброшено (RST) — признак инъекции RST';
      case TlsErrorKind.timeout:
        return 'таймаут — сервер не отвечает';
      case TlsErrorKind.certificateMismatch:
        return 'сертификат не соответствует имени';
      case TlsErrorKind.unknown:
        return 'неизвестная ошибка';
    }
  }

  /// Миллисекунды с точностью до целых.
  String _ms(Duration duration) => '${duration.inMilliseconds} мс';

  /// Дата в формате без времени.
  String _date(DateTime value) =>
      '${value.year}-${_two(value.month)}-${_two(value.day)}';

  String _two(int value) => value.toString().padLeft(2, '0');
}
