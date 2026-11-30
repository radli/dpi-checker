import 'package:dpi_core/dpi_core.dart';

/// Повторяет тот Android-отчёт, который прислал пользователь.
void main() {
  const classifier = DpiClassifier();

  final verdict = classifier.classify(
    dnsAnomalies: const [
      DnsAnomaly(
        kind: DnsAnomalyKind.serverError,
        title: 'Резолвер Система ответил ошибкой',
        detail:
            "SocketException: Failed host lookup: 'facebook.com' (OS Error: No address associated with hostname, errno = 7)",
        confidence: 0.4,
      ),
    ],
    systemAddresses: const [],
    referenceAddresses: const ['31.13.72.36'],
    tcpResults: const [
      TcpResult(
        host: '31.13.72.36',
        port: 443,
        outcome: TcpOutcome.connected,
      ),
    ],
    tlsResults: const [
      TlsResult(
        host: 'facebook.com',
        sniMode: SniMode.real,
        success: false,
        error: 'Таймаут рукопожатия 8000 мс',
        errorKind: TlsErrorKind.timeout,
      ),
      TlsResult(
        host: 'facebook.com',
        sniMode: SniMode.random,
        success: true,
      ),
    ],
    httpResult: null,
    controlReachable: false,
    controlResolved: true,
    localResolutionFailed: true,
    usedReferenceAddresses: true,
    host: 'facebook.com',
  );

  print('ДИАГНОЗ: ${verdict.kind.title} '
      '(уверенность ${(verdict.confidence * 100).round()}%)');
  print(verdict.summary);
  print("");
  for (final f in verdict.findings) {
    print('- ${f.title}');
    if (f.detail != null) print('  ${f.detail}');
    for (final e in f.evidence) {
      print('  · $e');
    }
  }
  print("");
  print('РЕКОМЕНДАЦИИ:');
  for (final r in verdict.recommendations) {
    print('- $r');
  }
}
