/// Сборка и разбор DNS-пакетов по RFC 1035.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../model/dns_models.dart';

/// Собирает DNS-запрос (UDP/TCP-формат) для имени [name] и типа [type].
Uint8List encodeDnsQuery(String name, int type, int id,
    {bool recursionDesired = true}) {
  final out = BytesBuilder();

  // Заголовок: ID, флаги, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT — ровно 12 байт.
  out.addByte((id >> 8) & 0xff);
  out.addByte(id & 0xff);
  out.addByte((recursionDesired ? 0x01 : 0x00) &
      0xff); // QR=0, OPCODE=0, AA=0, TC=0, RD
  out.addByte(0x00); // RA=0, Z=0, AD=0, CD=0, RCODE=0
  out.addByte(0x00);
  out.addByte(0x01); // QDCOUNT = 1
  out.addByte(0x00);
  out.addByte(0x00); // ANCOUNT = 0
  out.addByte(0x00);
  out.addByte(0x00); // NSCOUNT = 0
  out.addByte(0x00);
  out.addByte(0x00); // ARCOUNT = 0

  // Вопрос.
  _encodeName(out, name);
  out.addByte((type >> 8) & 0xff);
  out.addByte(type & 0xff);
  out.addByte(0x00);
  out.addByte(0x01); // CLASS IN

  return out.toBytes();
}

void _encodeName(BytesBuilder out, String name) {
  for (final label in name.split('.')) {
    if (label.isEmpty) continue;
    final bytes = utf8.encode(label);
    if (bytes.length > 63) {
      throw ArgumentError('Метка DNS длиннее 63 байт: $label');
    }
    out.addByte(bytes.length);
    out.add(bytes);
  }
  out.addByte(0);
}

/// Разобранное тело DNS-ответа.
class DnsMessage {
  const DnsMessage({
    required this.id,
    required this.flags,
    required this.rcode,
    required this.questions,
    required this.answers,
    required this.authorities,
    required this.additionals,
  });

  final int id;
  final int flags;
  final int rcode;
  final List<DnsQuestion> questions;
  final List<DnsRecord> answers;
  final List<DnsRecord> authorities;
  final List<DnsRecord> additionals;

  bool get isResponse => (flags & 0x8000) != 0;
  bool get authoritative => (flags & 0x0400) != 0;
  bool get truncated => (flags & 0x0200) != 0;
  bool get recursionDesired => (flags & 0x0100) != 0;
  bool get recursionAvailable => (flags & 0x0080) != 0;
  bool get authenticData => (flags & 0x0020) != 0;
}

/// Разбирает DNS-ответ. Бросает [FormatException], если пакет не похож на DNS.
DnsMessage decodeDnsMessage(Uint8List data) {
  if (data.length < 12) {
    throw FormatException('DNS-пакет слишком короткий: ${data.length} байт');
  }
  final r = ByteReader(data);
  final id = r.u16();
  final flags = r.u16();
  final qdCount = r.u16();
  final anCount = r.u16();
  final nsCount = r.u16();
  final arCount = r.u16();

  final questions = <DnsQuestion>[];
  for (var i = 0; i < qdCount; i++) {
    final name = _readName(r);
    final type = r.u16();
    final cls = r.u16();
    questions.add(DnsQuestion(name: name, type: type, dnsClass: cls));
  }

  final answers = _readRecords(r, anCount);
  final authorities = _readRecords(r, nsCount);
  final additionals = _readRecords(r, arCount);

  return DnsMessage(
    id: id,
    flags: flags,
    rcode: flags & 0x000f,
    questions: questions,
    answers: answers,
    authorities: authorities,
    additionals: additionals,
  );
}

List<DnsRecord> _readRecords(ByteReader r, int count) {
  final out = <DnsRecord>[];
  for (var i = 0; i < count; i++) {
    if (r.remaining <= 0) break;
    out.add(_readRecord(r));
  }
  return out;
}

DnsRecord _readRecord(ByteReader r) {
  final name = _readName(r);
  final type = r.u16();
  r.u16(); // CLASS
  final ttl = r.u32();
  final rdLength = r.u16();
  final start = r.pos;
  if (start + rdLength > r.data.length) {
    throw FormatException('Запись DNS выходит за пределы пакета');
  }

  String? address;
  String? target;
  String? raw;

  if (type == DnsType.a && rdLength == 4) {
    final b = r.take(4);
    address = '${b[0]}.${b[1]}.${b[2]}.${b[3]}';
  } else if (type == DnsType.aaaa && rdLength == 16) {
    final b = r.take(16);
    address = _formatIpv6(b);
  } else if (type == DnsType.cname) {
    target = _readName(r);
  } else if (type == DnsType.ns || type == DnsType.ptr) {
    target = _readName(r);
  } else if (type == DnsType.mx) {
    final pref = r.u16();
    final mx = _readName(r);
    raw = '$pref $mx';
  } else if (type == DnsType.txt) {
    final parts = <String>[];
    while (r.pos < start + rdLength) {
      final len = r.u8();
      parts.add(utf8.decode(r.take(len), allowMalformed: true));
    }
    raw = parts.join();
  }

  r.pos = start + rdLength;

  return DnsRecord(
    name: name,
    type: type,
    ttl: ttl,
    address: address,
    target: target,
    raw: raw,
  );
}

/// Читает имя с поддержкой сжатия (RFC 1035 §4.1.4).
String _readName(ByteReader r) {
  final labels = <String>[];
  var jumped = false;
  var restorePos = 0;
  var guard = 0;

  while (true) {
    if (guard++ > 128) {
      throw FormatException('Слишком длинная цепочка сжатия имён DNS');
    }
    if (r.pos >= r.data.length) {
      throw FormatException('Имя DNS оборвано на границе пакета');
    }
    final len = r.u8();
    if (len == 0) break;
    if ((len & 0xC0) == 0xC0) {
      final pointer = ((len & 0x3F) << 8) | r.u8();
      if (pointer >= r.data.length) {
        throw FormatException('Указатель сжатия имени вне пакета');
      }
      if (!jumped) {
        restorePos = r.pos;
        jumped = true;
      }
      r.pos = pointer;
      continue;
    }
    if (r.pos + len > r.data.length) {
      throw FormatException('Метка имени выходит за пределы пакета');
    }
    labels.add(utf8.decode(r.take(len), allowMalformed: true));
  }

  if (jumped) r.pos = restorePos;
  return labels.join('.');
}

String _formatIpv6(Uint8List b) {
  final parts = <String>[];
  for (var i = 0; i < 16; i += 2) {
    parts.add(((b[i] << 8) | b[i + 1]).toRadixString(16));
  }
  return parts.join(':');
}

/// Достаёт из ответа цепочку CNAME (в порядке следования).
List<String> extractCnameChain(DnsMessage message) {
  final chain = <String>[];
  for (final rec in message.answers) {
    if (rec.isCname && rec.target != null) {
      chain.add(rec.target!);
    }
  }
  return chain;
}

/// Минимальный TTL среди адресных записей.
int? minimumTtl(DnsMessage message) {
  final ttls =
      message.answers.where((r) => r.isAddress).map((r) => r.ttl).toList();
  if (ttls.isEmpty) return null;
  ttls.sort();
  return ttls.first;
}
