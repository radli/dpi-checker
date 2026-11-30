/// Эталонный DNS-запрос через DNS-over-HTTPS.
///
/// DoH нельзя подменить на UDP-пути (ответ приходит по TLS), поэтому он служит
/// «правдой» о том, какие адреса у домена на самом деле.
library;

import 'dart:convert';

import 'package:http/http.dart' as http;

import '../model/dns_models.dart';

/// Провайдеры DoH, которые мы используем как эталон.
///
/// Все три отдают JSON в формате DNS-over-HTTPS (`application/dns-json`).
/// Порядок важен только для выбора, чью ошибку показать: остальные пробуем
/// параллельно. В сетях, где Cloudflare и Google заблокированы, остаётся
/// Tencent, а если не повезло — UDP-резолверы по IP, которым имя разрешать не нужно.
enum DohProvider {
  tencent('Tencent', 'https://doh.pub/dns-query'),
  cloudflare('Cloudflare', 'https://cloudflare-dns.com/dns-query'),
  google('Google', 'https://dns.google/resolve');

  const DohProvider(this.label, this.endpoint);

  final String label;
  final String endpoint;
}

/// Исключение DoH-пробы.
class DohException implements Exception {
  const DohException(this.message);

  final String message;

  @override
  String toString() => 'DohException: $message';
}

/// Запрашивает [host] у DoH-провайдера и возвращает ответ в виде [DnsResponse].
Future<DnsResponse> queryDoh(
  DohProvider provider,
  String host, {
  int type = DnsType.a,
  Duration timeout = const Duration(seconds: 8),
  http.Client? client,
}) async {
  final ownClient = client == null;
  final httpClient = client ?? http.Client();
  final typeName = type == DnsType.aaaa ? 'AAAA' : 'A';

  final uri = Uri.parse(provider.endpoint).replace(
    queryParameters: {'name': host, 'type': typeName},
  );

  try {
    final response = await httpClient.get(
      uri,
      headers: const {'accept': 'application/dns-json'},
    ).timeout(timeout);

    if (response.statusCode != 200) {
      throw DohException('HTTP ${response.statusCode} от ${provider.label}');
    }

    final body = jsonDecode(utf8.decode(response.bodyBytes));
    if (body is! Map<String, dynamic>) {
      throw const DohException('Неожиданный формат ответа DoH');
    }

    final status = (body['Status'] as num?)?.toInt() ?? DnsRcode.noError;
    final answerList = (body['Answer'] as List?) ?? const [];
    final questionList = (body['Question'] as List?) ?? const [];

    final answers = <DnsRecord>[];
    final chain = <String>[];

    for (final item in answerList) {
      if (item is! Map) continue;
      final name = (item['name'] ?? '').toString();
      final rtype = (item['type'] as num?)?.toInt() ?? 0;
      final ttl = (item['TTL'] as num?)?.toInt() ?? 0;
      final data = (item['data'] ?? '').toString();

      if (rtype == DnsType.cname) {
        chain.add(data);
        answers.add(DnsRecord(name: name, type: rtype, ttl: ttl, target: data));
      } else if (rtype == DnsType.a) {
        answers
            .add(DnsRecord(name: name, type: rtype, ttl: ttl, address: data));
      } else if (rtype == DnsType.aaaa) {
        answers
            .add(DnsRecord(name: name, type: rtype, ttl: ttl, address: data));
      } else {
        answers.add(DnsRecord(name: name, type: rtype, ttl: ttl, raw: data));
      }
    }

    final questions = <DnsQuestion>[];
    for (final item in questionList) {
      if (item is! Map) continue;
      questions.add(
        DnsQuestion(
          name: (item['name'] ?? '').toString(),
          type: (item['type'] as num?)?.toInt() ?? type,
        ),
      );
    }

    final ttls = answers.where((r) => r.isAddress).map((r) => r.ttl).toList()
      ..sort();

    return DnsResponse(
      server: '${provider.label} (DoH)',
      transport: DnsTransport.doh,
      rcode: status,
      answers: answers,
      cnameChain: chain,
      questions: questions,
      ttl: ttls.isEmpty ? null : ttls.first,
      recursionAvailable: (body['RA'] as bool?) ?? false,
    );
  } on DohException {
    rethrow;
  } catch (e) {
    throw DohException('$e');
  } finally {
    if (ownClient) httpClient.close();
  }
}
