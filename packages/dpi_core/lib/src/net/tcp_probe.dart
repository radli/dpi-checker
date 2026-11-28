/// TCP-проба: доходит ли соединение до сервера.
library;

import 'dart:async';
import 'dart:io';

import '../model/net_models.dart';

/// Коды ошибок сокетов, которые считаем отказом соединения (RST).
const _econnrefused = {61, 111, 10061};
const _etimedout = {60, 110, 10060};
const _ehostunreach = {65, 113, 10065};
const _enetunreach = {51, 101};
const _econnreset = {54, 104, 10054};

/// Проверяет, устанавливается ли TCP-соединение с [host]:[port].
Future<TcpResult> probeTcp(
  String host,
  int port, {
  Duration timeout = const Duration(seconds: 6),
}) async {
  final sw = Stopwatch()..start();
  Socket? socket;
  try {
    socket = await Socket.connect(host, port, timeout: timeout);
    sw.stop();
    return TcpResult(
      host: host,
      port: port,
      outcome: TcpOutcome.connected,
      latency: sw.elapsed,
    );
  } on SocketException catch (e) {
    sw.stop();
    return TcpResult(
      host: host,
      port: port,
      outcome: _classify(e),
      latency: sw.elapsed,
      error: e.message,
      errorCode: e.osError?.errorCode,
      resetImmediately: _isReset(e),
    );
  } on TimeoutException {
    sw.stop();
    return TcpResult(
      host: host,
      port: port,
      outcome: TcpOutcome.timeout,
      latency: sw.elapsed,
      error: 'Таймаут ${timeout.inMilliseconds} мс',
    );
  } finally {
    socket?.destroy();
  }
}

TcpOutcome _classify(SocketException e) {
  final code = e.osError?.errorCode;
  if (code != null) {
    if (_econnrefused.contains(code)) return TcpOutcome.refused;
    if (_etimedout.contains(code)) return TcpOutcome.timeout;
    if (_ehostunreach.contains(code) || _enetunreach.contains(code)) {
      return TcpOutcome.error;
    }
    if (_econnreset.contains(code)) return TcpOutcome.refused;
  }
  final text = '${e.message} ${e.osError?.message ?? ''}'.toLowerCase();
  if (text.contains('refused')) return TcpOutcome.refused;
  if (text.contains('timed out') || text.contains('timeout')) {
    return TcpOutcome.timeout;
  }
  if (text.contains('reset')) return TcpOutcome.refused;
  if (text.contains('unreachable')) return TcpOutcome.error;
  return TcpOutcome.error;
}

bool _isReset(SocketException e) {
  final code = e.osError?.errorCode;
  if (code != null && _econnreset.contains(code)) return true;
  return '${e.message} ${e.osError?.message ?? ''}'
      .toLowerCase()
      .contains('reset');
}
