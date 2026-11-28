/// Системный резолвер: что реально видит браузер на этой машине.
library;

import 'dart:io';

import '../model/dns_models.dart';

/// Результат обращения к системному резолверу.
class SystemResolution {
  const SystemResolution({
    required this.addresses,
    this.error,
    this.localServers = const [],
    this.localResponse,
  });

  /// Адреса, которые вернул системный резолвер.
  final List<String> addresses;
  final String? error;

  /// Локальные DNS-серверы, прочитанные из системной конфигурации.
  final List<String> localServers;

  /// Ответ локального резолвера, если удалось опросить его напрямую (с TTL).
  final DnsResponse? localResponse;

  bool get isEmpty => addresses.isEmpty;
}

/// Спрашивает системный резолвер через [InternetAddress.lookup].
Future<SystemResolution> resolveWithSystem(String host,
    {Duration timeout = const Duration(seconds: 8)}) async {
  try {
    final addresses = await InternetAddress.lookup(host)
        .timeout(timeout)
        .then((list) => list.map((a) => a.address).toList());
    final servers = readLocalDnsServers();
    return SystemResolution(addresses: addresses, localServers: servers);
  } catch (e) {
    return SystemResolution(addresses: const [], error: '$e');
  }
}

/// Читает адреса локальных DNS-серверов из системной конфигурации.
///
/// На macOS/Linux/Android это `/etc/resolv.conf`. На Windows файла нет —
/// там остаётся только сравнение по адресам, без TTL.
List<String> readLocalDnsServers() {
  try {
    final file = File('/etc/resolv.conf');
    if (!file.existsSync()) return const [];
    final out = <String>[];
    for (final line in file.readAsLinesSync()) {
      final trimmed = line.trim();
      if (trimmed.isEmpty || trimmed.startsWith('#')) continue;
      if (!trimmed.startsWith('nameserver')) continue;
      final parts = trimmed.split(RegExp(r'\s+'));
      if (parts.length >= 2) {
        final address = parts[1];
        if (out.contains(address)) continue;
        out.add(address);
      }
    }
    return out;
  } catch (_) {
    return const [];
  }
}
