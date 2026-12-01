/// Живая проверка пробы «без SNI» и дифференциальных SNI-проб.
///
/// Запуск:
/// ```
/// dart run tool/live_none_probe.dart facebook.com
/// ```
library;

import 'package:dpi_core/dpi_core.dart';

Future<void> main(List<String> args) async {
  final host = args.isEmpty ? 'facebook.com' : args.first;
  final resolution = await resolveWithSystem(host);
  final ip = resolution.addresses.isNotEmpty
      ? resolution.addresses.first
      : '31.13.72.36';
  print('=== $host → $ip');
  print('');

  final none = await probeTls(ip, 443, host: host, sniMode: SniMode.none);
  print('SniMode.none:   success=${none.success} '
      'serverName=${none.serverName} error=${none.error}');

  final random = await probeTls(ip, 443, host: host, sniMode: SniMode.random);
  print('SniMode.random: success=${random.success} '
      'issuer=${random.issuer}');

  final real = await probeTls(ip, 443, host: host, sniMode: SniMode.real);
  print('SniMode.real:   success=${real.success} error=${real.error}');

  print('');
  final raw = await probeWithoutSni(ip, 443);
  print('Прямая проба без SNI: ${raw.summary}');
  print('  сервер ответил: ${raw.serverResponded}');
}
