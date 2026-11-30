/// Сбор внешнего IP-адреса, оператора и автономной системы.
///
/// Собирается по кнопке и только с явного согласия пользователя: сторонний
/// сервис видит адрес, с которого пришёл запрос. По умолчанию выключено —
/// см. `CheckerConfig.collectIpInfo`.
library;

import 'dart:convert';
import 'dart:io';

import 'evidence_models.dart';

/// Собирает сведения о подключении через сторонний сервис.
class IpInfoCollector {
  const IpInfoCollector({
    this.timeout = const Duration(seconds: 8),
    this.services = const [
      IpService('ipwho.is', 'https://ipwho.is/'),
      IpService('ipapi.co', 'https://ipapi.co/json/'),
    ],
  });

  /// Таймаут запроса.
  final Duration timeout;

  /// Сервисы: пробуем по очереди, пока не ответит первый.
  final List<IpService> services;

  /// Собирает сведения о подключении.
  ///
  /// Возвращает [IpInfo] с заполненным [IpInfo.error], если ничего не вышло.
  Future<IpInfo> collect() async {
    IpInfo? lastError;

    for (final service in services) {
      try {
        final client = HttpClient()
          ..connectionTimeout = timeout
          ..userAgent = 'Mozilla/5.0 (compatible; DPI-Checker/0.1)';

        final request =
            await client.getUrl(Uri.parse(service.url)).timeout(timeout);
        final response = await request.close().timeout(timeout);
        final body = await response.transform(utf8.decoder).join();
        client.close();

        if (response.statusCode != 200) {
          lastError = IpInfo(
            ip: null,
            source: service.name,
            error: 'Сервис ${service.name} ответил кодом '
                '${response.statusCode}',
          );
          continue;
        }

        final decoded = jsonDecode(body);
        if (decoded is! Map) {
          lastError = IpInfo(
            ip: null,
            source: service.name,
            error: 'Сервис ${service.name} вернул неожиданный ответ',
          );
          continue;
        }

        final info = _parse(service.name, decoded);
        if (info.isOk) return info;
        lastError = info;
      } catch (e) {
        lastError = IpInfo(
          ip: null,
          source: service.name,
          error: 'Не удалось получить данные: $e',
        );
      }
    }

    return lastError ??
        const IpInfo(
          ip: null,
          error: 'Не удалось определить внешний адрес',
        );
  }

  IpInfo _parse(String source, Map decoded) {
    final ip = _firstString(decoded, ['ip', 'ip_address', 'query']);

    // ipwho.is: connection → asn/isp/org; ipapi.co: org, asn (строка).
    final connection = decoded['connection'];
    String? operator;
    String? asn;

    if (connection is Map) {
      operator = _firstString(connection, ['isp', 'org']);
      final asnValue = connection['asn'];
      if (asnValue is num) asn = 'AS$asnValue';
      if (asnValue is String) asn = asnValue;
    }

    operator ??=
        _firstString(decoded, ['org', 'organization', 'isp', 'company']);
    final asnValue = decoded['asn'];
    if (asn != null && asn.isNotEmpty) {
      asn = asn.startsWith('AS') ? asn : 'AS$asn';
    } else if (asnValue is num) {
      asn = 'AS$asnValue';
    } else if (asnValue is String && asnValue.isNotEmpty) {
      asn = asnValue.startsWith('AS') ? asnValue : 'AS$asnValue';
    }

    final country = _firstString(decoded, ['country', 'country_code']);
    final city = _firstString(decoded, ['city']);

    return IpInfo(
      ip: ip,
      operator: operator,
      asn: asn,
      country: country,
      city: city,
      source: source,
      error: ip == null ? 'Сервис не вернул адрес' : null,
    );
  }

  String? _firstString(Map map, List<String> keys) {
    for (final key in keys) {
      final value = map[key];
      if (value is String && value.trim().isNotEmpty) return value.trim();
    }
    return null;
  }
}

/// Сторонний сервис с данными о подключении.
class IpService {
  const IpService(this.name, this.url);

  /// Название сервиса.
  final String name;

  /// Адрес API.
  final String url;
}
