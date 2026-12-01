/// dpi_core — ядро диагностики доступности сайта и блокировок.
///
/// Чистый Dart: не зависит от Flutter, поэтому ядро тестируется обычным
/// `dart test` и переиспользуется на всех платформах.
library;

export 'src/batch/batch_checker.dart';
export 'src/batch/batch_models.dart';
export 'src/config/checker_config.dart';
export 'src/dns/dns_analyzer.dart';
export 'src/dns/dns_message.dart';
export 'src/dns/dns_resolver.dart';
export 'src/dns/doh_resolver.dart';
export 'src/dns/system_resolver.dart';
export 'src/dpi/classifier.dart';
export 'src/evidence/command_runner.dart';
export 'src/evidence/complaint_builder.dart';
export 'src/evidence/console_encoding.dart';
export 'src/evidence/evidence_models.dart';
export 'src/evidence/ip_info_collector.dart';
export 'src/evidence/probe_collector.dart';
export 'src/evidence/report_builder.dart';
export 'src/model/dns_models.dart';
export 'src/model/net_models.dart';
export 'src/model/verdict.dart';
export 'src/net/certificate.dart';
export 'src/net/http_probe.dart';
export 'src/net/tcp_probe.dart';
export 'src/net/tls_hello.dart';
export 'src/net/tls_probe.dart';
export 'src/site_checker.dart';
