/// Сравнение ответов разных резолверов и поиск признаков подмены DNS.
library;

import '../model/dns_models.dart';

/// Признаки того, что ответ подменён.
class DnsAnalyzer {
  const DnsAnalyzer();

  /// Сравнивает ответы [responses] с эталоном [reference].
  DnsComparison analyze({
    required Map<String, DnsResponse> responses,
    DnsResponse? reference,
    String? systemKey,
  }) {
    final anomalies = <DnsAnomaly>[];

    final referenceAddresses = reference?.uniqueAddresses ?? const <String>[];
    final system = systemKey == null ? null : responses[systemKey];

    // 1. Системный резолвер не ответил, а эталон ответил — домен заблокирован на уровне DNS.
    if (system != null && reference != null) {
      if (system.isEmpty && referenceAddresses.isNotEmpty) {
        anomalies.add(
          DnsAnomaly(
            kind: DnsAnomalyKind.blocked,
            title: 'DNS-блокировка: системный резолвер не отдал адрес',
            detail:
                'Системный резолвер вернул ${system.rcode == DnsRcode.nameError ? 'NXDOMAIN' : 'пустой ответ'}, '
                'а эталонный DoH-резолвер отдал ${referenceAddresses.length} адр.',
            evidence: [
              'Система: ${_describe(system)}',
              'Эталон (DoH): ${referenceAddresses.join(', ')}',
            ],
            confidence: 0.9,
          ),
        );
      }

      // 2. В ответе системного резолвера — адрес-заглушка.
      for (final a in system.uniqueAddresses) {
        if (isSinkhole(a)) {
          anomalies.add(
            DnsAnomaly(
              kind: DnsAnomalyKind.sinkhole,
              title: 'Подмена DNS на заглушку: $a',
              detail:
                  'Системный резолвер вернул нерабочий адрес вместо настоящего.',
              evidence: [
                'Система: ${system.uniqueAddresses.join(', ')}',
                'Эталон (DoH): ${referenceAddresses.join(', ')}',
              ],
              confidence: 0.95,
            ),
          );
          break;
        }
      }

      // 3. Набор адресов отличается от эталона.
      final systemAddresses = system.uniqueAddresses;
      if (systemAddresses.isNotEmpty &&
          referenceAddresses.isNotEmpty &&
          !_sameSet(systemAddresses, referenceAddresses)) {
        final missing = referenceAddresses
            .where((a) => !systemAddresses.contains(a))
            .toList();
        final extra = systemAddresses
            .where((a) => !referenceAddresses.contains(a))
            .toList();

        if (missing.isNotEmpty && extra.isEmpty) {
          anomalies.add(
            DnsAnomaly(
              kind: DnsAnomalyKind.partialAnswer,
              title: 'Частичная подмена ответа DNS',
              detail:
                  'В ответе системного резолвера не хватает ${missing.length} из '
                  '${referenceAddresses.length} настоящих адресов.',
              evidence: [
                'Не хватает: ${missing.join(', ')}',
                'Система: ${systemAddresses.join(', ')}',
              ],
              confidence: 0.6,
            ),
          );
        } else if (extra.isNotEmpty) {
          anomalies.add(
            DnsAnomaly(
              kind: DnsAnomalyKind.addressMismatch,
              title: 'Ответ DNS не совпадает с эталоном',
              detail:
                  'Системный резолвер отдал адреса, которых нет в эталонном ответе.',
              evidence: [
                'Лишние: ${extra.join(', ')}',
                'Эталон (DoH): ${referenceAddresses.join(', ')}',
              ],
              confidence: 0.5,
            ),
          );
        }
      }

      // 4. TTL системного резолвера отличается от эталонного.
      final systemTtl = system.ttl;
      final referenceTtl = reference.ttl;
      if (systemTtl != null &&
          referenceTtl != null &&
          systemAddresses.isNotEmpty) {
        final diff = (systemTtl - referenceTtl).abs();
        if (diff >= 60 && diff > referenceTtl * 0.5) {
          anomalies.add(
            DnsAnomaly(
              kind: DnsAnomalyKind.ttlMismatch,
              title: 'TTL не совпадает с эталонным',
              detail:
                  'Системный резолвер: TTL $systemTtl, эталон: TTL $referenceTtl. '
                  'Разный TTL — признак ответа из другого источника.',
              evidence: [
                'Система: TTL $systemTtl',
                'Эталон (DoH): TTL $referenceTtl',
              ],
              confidence: 0.45,
            ),
          );
        }
      }

      // 5. CNAME-цепочка ведёт не туда.
      final systemChain = system.cnameChain;
      final referenceChain = reference.cnameChain;
      if (systemChain.isNotEmpty &&
          referenceChain.isNotEmpty &&
          !_sameSet(systemChain, referenceChain)) {
        anomalies.add(
          DnsAnomaly(
            kind: DnsAnomalyKind.cnameSubstitution,
            title: 'CNAME-цепочка подменена',
            detail: 'Системный резолвер: ${systemChain.join(' → ')}. '
                'Эталон: ${referenceChain.join(' → ')}.',
            evidence: [
              'Система: ${systemChain.join(' → ')}',
              'Эталон (DoH): ${referenceChain.join(' → ')}',
            ],
            confidence: 0.55,
          ),
        );
      }
    }

    // 6. Ошибки самих резолверов.
    for (final entry in responses.entries) {
      final r = entry.value;
      if (r.error != null ||
          (r.rcode != DnsRcode.noError && r.rcode != DnsRcode.nameError)) {
        anomalies.add(
          DnsAnomaly(
            kind: DnsAnomalyKind.serverError,
            title: 'Резолвер ${entry.key} ответил ошибкой',
            detail: r.error ?? DnsRcode.name(r.rcode),
            confidence: 0.4,
          ),
        );
      }
    }

    // 7. DoH недоступен — возможно, фильтруют зашифрованный DNS.
    if (reference != null && reference.error != null) {
      anomalies.add(
        DnsAnomaly(
          kind: DnsAnomalyKind.dohBlocked,
          title: 'DNS-over-HTTPS недоступен',
          detail: 'Эталонный резолвер не ответил: ${reference.error}. '
              'Частые причины: фильтрация DoH, блокировка IP провайдера DoH, проблемы с сетью.',
          confidence: 0.35,
        ),
      );
    }

    return DnsComparison(
      responses: responses,
      anomalies: anomalies,
      reference: reference,
    );
  }

  /// true — адрес похож на заглушку (0.0.0.0, localhost, приватные сети).
  bool isSinkhole(String address) {
    final a = address.trim().toLowerCase();
    if (a == '0.0.0.0' || a == '::' || a == '::0') return true;
    if (a == '127.0.0.1' || a.startsWith('127.')) return true;
    if (a == '255.255.255.255') return true;
    if (a.startsWith('10.')) return true;
    if (a.startsWith('192.168.')) return true;
    if (a.startsWith('172.')) {
      final parts = a.split('.');
      if (parts.length == 4) {
        final second = int.tryParse(parts[1]);
        if (second != null && second >= 16 && second <= 31) return true;
      }
    }
    if (a.startsWith('169.254.')) return true; // link-local
    if (a.startsWith('fe80:') || a.startsWith('fc') || a.startsWith('fd')) {
      return true;
    }
    return false;
  }

  bool _sameSet(List<String> a, List<String> b) {
    if (a.length != b.length) return false;
    final setA = a.toSet();
    for (final x in b) {
      if (!setA.contains(x)) return false;
    }
    return true;
  }

  String _describe(DnsResponse r) {
    if (r.addresses.isNotEmpty) return r.addresses.join(', ');
    if (r.isNxDomain) return 'NXDOMAIN';
    if (r.error != null) return r.error!;
    return 'пустой ответ (rcode ${DnsRcode.name(r.rcode)})';
  }
}
