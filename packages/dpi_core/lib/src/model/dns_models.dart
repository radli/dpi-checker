/// Модели DNS-слоя: запрос, ответ, аномалия.
library;

import 'dart:typed_data';

/// Тип DNS-записи (поддерживаемые подмножество RFC 1035).
class DnsType {
  static const int a = 1;
  static const int ns = 2;
  static const int cname = 5;
  static const int soa = 6;
  static const int ptr = 12;
  static const int mx = 15;
  static const int txt = 16;
  static const int aaaa = 28;
  static const int https = 65;

  static String name(int type) {
    switch (type) {
      case a:
        return 'A';
      case ns:
        return 'NS';
      case cname:
        return 'CNAME';
      case soa:
        return 'SOA';
      case ptr:
        return 'PTR';
      case mx:
        return 'MX';
      case txt:
        return 'TXT';
      case aaaa:
        return 'AAAA';
      case https:
        return 'HTTPS';
      default:
        return 'TYPE$type';
    }
  }
}

/// Коды ответов DNS (rcode).
class DnsRcode {
  static const int noError = 0;
  static const int formatError = 1;
  static const int serverFailure = 2;
  static const int nameError = 3; // NXDOMAIN
  static const int notImplemented = 4;
  static const int refused = 5;

  static String name(int rcode) {
    switch (rcode) {
      case noError:
        return 'NOERROR';
      case formatError:
        return 'FORMERR';
      case serverFailure:
        return 'SERVFAIL';
      case nameError:
        return 'NXDOMAIN';
      case notImplemented:
        return 'NOTIMP';
      case refused:
        return 'REFUSED';
      default:
        return 'RCODE$rcode';
    }
  }
}

/// Транспорт, по которому ушёл DNS-запрос.
enum DnsTransport {
  udp('UDP'),
  tcp('TCP'),
  doh('DoH');

  const DnsTransport(this.label);

  final String label;
}

/// Вопрос из раздела QUESTION.
class DnsQuestion {
  const DnsQuestion(
      {required this.name, required this.type, this.dnsClass = 1});

  final String name;
  final int type;
  final int dnsClass;
}

/// Одна запись из раздела ANSWER (упрощённая: A/AAAA/CNAME + прочие как «сырой» текст).
class DnsRecord {
  const DnsRecord({
    required this.name,
    required this.type,
    required this.ttl,
    this.address,
    this.target,
    this.raw,
  });

  final String name;
  final int type;
  final int ttl;

  /// Адрес для A/AAAA.
  final String? address;

  /// Цель для CNAME.
  final String? target;

  /// Значение для остальных типов (MX/TXT/NS) в виде строки.
  final String? raw;

  bool get isCname => type == DnsType.cname;
  bool get isAddress => type == DnsType.a || type == DnsType.aaaa;
}

/// Разобранный DNS-ответ.
class DnsResponse {
  const DnsResponse({
    required this.server,
    required this.transport,
    required this.rcode,
    required this.answers,
    required this.cnameChain,
    required this.questions,
    this.authorities = const [],
    this.ttl,
    this.truncated = false,
    this.authoritative = false,
    this.recursionAvailable = false,
    this.latency,
    this.error,
  });

  /// Адрес резолвера, к которому обращались («система» для локального).
  final String server;
  final DnsTransport transport;
  final int rcode;
  final List<DnsRecord> answers;

  /// Полная цепочка CNAME (от исходного имени к конечному).
  final List<String> cnameChain;
  final List<DnsQuestion> questions;
  final List<DnsRecord> authorities;

  /// Минимальный TTL среди A/AAAA-записей (для сравнения с эталоном).
  final int? ttl;
  final bool truncated;
  final bool authoritative;
  final bool recursionAvailable;
  final Duration? latency;
  final String? error;

  bool get isSuccess => rcode == DnsRcode.noError && error == null;

  bool get isNxDomain => rcode == DnsRcode.nameError;

  /// Адреса (A/AAAA), полученные в ответе.
  List<String> get addresses => [
        for (final r in answers)
          if (r.address != null) r.address!,
      ];

  /// Уникальные адреса без повторов, в исходном порядке.
  List<String> get uniqueAddresses {
    final seen = <String>{};
    final out = <String>[];
    for (final a in addresses) {
      if (seen.add(a)) out.add(a);
    }
    return out;
  }

  /// Ответ без адресов и без CNAME-цепочки — то есть «домен не найден».
  bool get isEmpty =>
      answers.every((r) => !r.isAddress && !r.isCname) && cnameChain.isEmpty;
}

/// Конфигурация резолвера, который мы опрашиваем сами.
class DnsServer {
  const DnsServer({
    required this.host,
    this.port = 53,
    this.label,
    this.isSystem = false,
  });

  final String host;
  final int port;

  /// Человекочитаемое имя («Cloudflare», «Google»).
  final String? label;

  /// true — локальный резолвер системы.
  final bool isSystem;

  String get displayName => label ?? '$host:$port';

  @override
  String toString() => displayName;
}

/// Аномалия, найденная при сравнении ответов.
class DnsAnomaly {
  const DnsAnomaly({
    required this.kind,
    required this.title,
    this.detail,
    this.evidence = const [],
    this.confidence = 0.5,
  });

  final DnsAnomalyKind kind;
  final String title;
  final String? detail;
  final List<String> evidence;
  final double confidence;
}

/// Типы DNS-аномалий.
enum DnsAnomalyKind {
  /// Ответ подменён на заглушку (0.0.0.0, 127.0.0.1, приватный адрес).
  sinkhole,

  /// Домен не резолвится у провайдера, но резолвится у эталона.
  blocked,

  /// Локальный резолвер ответил «домена нет» (NXDOMAIN или пустой ответ).
  ///
  /// Само по себе это ещё не приговор: домен может быть просто несуществующим.
  /// Приговор — если контрольный домен при этом резолвится.
  localNxDomain,

  /// Часть настоящих адресов подменена или вырезана.
  partialAnswer,

  /// Набор адресов не совпадает с эталоном.
  addressMismatch,

  /// TTL системного резолвера не совпадает с эталонным.
  ttlMismatch,

  /// CNAME ведёт в сторону, отличную от эталонной.
  cnameSubstitution,

  /// Эталонный резолвер недоступен (заблокирован в стране или нет сети).
  referenceUnavailable,

  /// Резолвер вернул ошибку (SERVFAIL/REFUSED) или не ответил вовсе.
  serverError,
}

/// Результат сравнения ответов нескольких резолверов.
class DnsComparison {
  const DnsComparison({
    required this.responses,
    this.anomalies = const [],
    this.reference,
  });

  /// Ответы по всем опрошенным резолверам.
  final Map<String, DnsResponse> responses;

  /// Найденные аномалии.
  final List<DnsAnomaly> anomalies;

  /// Эталонный ответ (DoH), если удалось получить.
  final DnsResponse? reference;

  bool get hasAnomalies => anomalies.isNotEmpty;
}

/// Утилиты для работы с байтами.
class ByteReader {
  ByteReader(this.data);

  final Uint8List data;
  int pos = 0;

  int get remaining => data.length - pos;

  int u8() => data[pos++];

  int u16() {
    final v = (data[pos] << 8) | data[pos + 1];
    pos += 2;
    return v;
  }

  int u32() {
    final v = (data[pos] << 24) |
        (data[pos + 1] << 16) |
        (data[pos + 2] << 8) |
        data[pos + 3];
    pos += 4;
    return v;
  }

  Uint8List take(int n) {
    final slice = Uint8List.sublistView(data, pos, pos + n);
    pos += n;
    return slice;
  }
}
