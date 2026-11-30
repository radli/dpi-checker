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
    final referenceAvailable = reference != null && reference.error == null;
    final system = systemKey == null ? null : responses[systemKey];

    // Резолвер ответил, но сказал «такого домена нет» — это определённый отказ.
    // Отличаем его от «резолвер не ответил вовсе»: второе — проблема сети, а не
    // признак блокировки домена.
    final systemDefinitiveNegative =
        system != null && system.error == null && system.isEmpty;

    // 1. Локальный резолвер не находит домен.
    if (systemDefinitiveNegative) {
      anomalies.add(
        DnsAnomaly(
          kind: DnsAnomalyKind.localNxDomain,
          title: 'Локальный DNS не находит домен',
          detail: system.isNxDomain
              ? 'Резолвер ответил NXDOMAIN — в его зоне такого имени нет.'
              : 'Резолвер ответил без адресов (rcode ${DnsRcode.name(system.rcode)}).',
          evidence: ['Система: ${_describe(system)}'],
          confidence: 0.6,
        ),
      );
    }

    // 2. Системный резолвер не ответил, а эталон ответил — домен заблокирован
    //    на уровне DNS. Обязательное условие: локальный резолвер именно ответил
    //    «нет», а не упал с сетевой ошибкой.
    if (systemDefinitiveNegative && referenceAddresses.isNotEmpty) {
      anomalies.add(
        DnsAnomaly(
          kind: DnsAnomalyKind.blocked,
          title: 'DNS-блокировка: локальный резолвер не отдал адрес',
          detail:
              'Системный резолвер вернул ${system.isNxDomain ? 'NXDOMAIN' : 'пустой ответ'}, '
              'а эталонный резолвер отдал ${referenceAddresses.length} адр.',
          evidence: [
            'Система: ${_describe(system)}',
            'Эталон: ${referenceAddresses.join(', ')}',
          ],
          confidence: 0.9,
        ),
      );
    }

    // 3. Сравнение локального ответа с эталоном.
    if (system != null && reference != null) {
      // 3.1. В ответе системного резолвера — адрес-заглушка.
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
              title: 'В ответе локального DNS меньше адресов, чем в эталонном',
              detail:
                  'Не хватает ${missing.length} из ${referenceAddresses.length} '
                  'эталонных адресов. Такое бывает и без подмены: CDN отдаёт '
                  'разные наборы адресов разным резолверам.',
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
              title: 'Набор адресов отличается от эталонного',
              detail:
                  'Локальный резолвер отдал адреса, которых нет в эталонном '
                  'ответе. Обычно это работа CDN, а не подмена.',
              evidence: [
                'Лишние: ${extra.join(', ')}',
                'Эталон: ${referenceAddresses.join(', ')}',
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
              title: 'TTL локального DNS отличается от эталонного',
              detail:
                  'Локальный резолвер: TTL $systemTtl, эталон: TTL $referenceTtl. '
                  'У разных резолверов TTL свои (это нормально), поэтому само по '
                  'себе расхождение ничего не доказывает.',
              evidence: [
                'Система: TTL $systemTtl',
                'Эталон: TTL $referenceTtl',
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
            title: 'CNAME-цепочка отличается от эталонной',
            detail: 'Локальный резолвер: ${systemChain.join(' → ')}. '
                'Эталон: ${referenceChain.join(' → ')}. Различаться могут и '
                'честные CDN-цепочки — смотрите в связке с остальными признаками.',
            evidence: [
              'Система: ${systemChain.join(' → ')}',
              'Эталон: ${referenceChain.join(' → ')}',
            ],
            confidence: 0.55,
          ),
        );
      }
    }

    // 6. Ошибка локального резолвера. Смотрим только на него: ошибки
    //    публичных резолверов — это фон, а не повод сомневаться в доступе.
    if (system != null &&
        (system.error != null ||
            (system.rcode != DnsRcode.noError &&
                system.rcode != DnsRcode.nameError))) {
      anomalies.add(
        DnsAnomaly(
          kind: DnsAnomalyKind.serverError,
          title: 'Резолвер ${system.server} ответил ошибкой',
          detail: system.error ?? DnsRcode.name(system.rcode),
          confidence: 0.4,
        ),
      );
    }

    // 7. Эталон недоступен — эталонный DoH-резолвер заблокирован в стране
    //    или до него нет сети. Это не признак блокировки проверяемого домена.
    if (!referenceAvailable) {
      anomalies.add(
        DnsAnomaly(
          kind: DnsAnomalyKind.referenceUnavailable,
          title: 'Эталонный резолвер недоступен',
          detail: reference?.error != null
              ? 'Эталонный резолвер не ответил: ${reference!.error}. '
                  'Частые причины: фильтрация DoH, блокировка IP провайдера DoH, '
                  'проблемы с сетью. Сравнить ответ с эталоном не удалось.'
              : 'Эталонный резолвер недоступен, сравнить ответ с эталоном не удалось.',
          confidence: 0.3,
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
    if (r.error != null) return r.error!;
    if (r.addresses.isNotEmpty) return r.addresses.join(', ');
    if (r.isNxDomain) return 'NXDOMAIN';
    return 'пустой ответ (rcode ${DnsRcode.name(r.rcode)})';
  }
}
