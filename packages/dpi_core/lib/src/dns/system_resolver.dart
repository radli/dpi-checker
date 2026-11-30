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
    final servers = await readLocalDnsServers();
    return SystemResolution(addresses: addresses, localServers: servers);
  } catch (e) {
    return SystemResolution(addresses: const [], error: '$e');
  }
}

Future<List<String>>? _cachedLocalServers;

/// Читает адреса локальных DNS-серверов из системной конфигурации.
///
/// Где искать:
///
/// * macOS — `scutil --dns` (в `/etc/resolv.conf` попадает не всё, а при VPN
///   туда может прописаться устаревший сервер);
/// * Windows — `Get-DnsClientServerAddress` (команда не зависит от языка
///   интерфейса, в отличие от `ipconfig /all`);
/// * Linux и Android — `/etc/resolv.conf`.
///
/// Возвращаются только IPv4-адреса: наш UDP-клиент работает по IPv4.
Future<List<String>> readLocalDnsServers() {
  return _cachedLocalServers ??= _readLocalDnsServers();
}

Future<List<String>> _readLocalDnsServers() async {
  final out = <String>[];

  if (Platform.isMacOS) {
    final scutil = await _run('scutil', ['--dns']);
    if (scutil != null) _addAll(out, _parseScutilDns(scutil));
  } else if (Platform.isWindows) {
    final powershell = await _run('powershell', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      '(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses',
    ]);
    if (powershell != null) _addAll(out, _parseLines(powershell));
  }

  final resolvConf = await _readText('/etc/resolv.conf');
  if (resolvConf != null) _addAll(out, _parseResolvConf(resolvConf));

  return out;
}

/// Выполняет команду и возвращает её вывод, null — если не получилось.
Future<String?> _run(String executable, List<String> arguments) async {
  try {
    final result = await Process.run(executable, arguments)
        .timeout(const Duration(seconds: 5));
    if (result.exitCode != 0) return null;
    final out = result.stdout.toString();
    return out.trim().isEmpty ? null : out;
  } catch (_) {
    return null;
  }
}

Future<String?> _readText(String path) async {
  try {
    final file = File(path);
    if (!await file.exists()) return null;
    return await file.readAsString();
  } catch (_) {
    return null;
  }
}

/// Разбирает вывод `scutil --dns`: строки вида `nameserver[0] : 192.168.0.1`.
List<String> _parseScutilDns(String output) {
  final out = <String>[];
  final pattern = RegExp(r'nameserver\[\d+\]\s*:\s*(\S+)');
  for (final match in pattern.allMatches(output)) {
    final address = match.group(1) ?? '';
    if (address.isNotEmpty) out.add(address);
  }
  return out;
}

/// Разбирает `/etc/resolv.conf`.
List<String> _parseResolvConf(String content) {
  final out = <String>[];
  for (final line in content.split('\n')) {
    final trimmed = line.trim();
    if (trimmed.isEmpty || trimmed.startsWith('#')) continue;
    if (!trimmed.startsWith('nameserver')) continue;
    final parts = trimmed.split(RegExp(r'\s+'));
    if (parts.length >= 2) out.add(parts[1]);
  }
  return out;
}

/// Разбирает вывод, где адреса идут по одному в строке.
List<String> _parseLines(String output) {
  final out = <String>[];
  for (final line in output.split('\n')) {
    final trimmed = line.trim();
    if (trimmed.isEmpty) continue;
    out.add(trimmed);
  }
  return out;
}

/// Добавляет адреса в список, оставляя только IPv4 и убирая повторы.
void _addAll(List<String> target, List<String> candidates) {
  for (final candidate in candidates) {
    final address = candidate.trim();
    if (address.isEmpty) continue;
    if (!_isIpv4(address)) continue;
    if (target.contains(address)) continue;
    target.add(address);
  }
}

bool _isIpv4(String value) {
  final parts = value.split('.');
  if (parts.length != 4) return false;
  for (final part in parts) {
    final n = int.tryParse(part);
    if (n == null || n < 0 || n > 255) return false;
  }
  return true;
}
