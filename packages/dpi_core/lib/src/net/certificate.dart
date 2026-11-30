/// Разбор сертификата: имена из subjectAltName.
///
/// Имя домена в современных сертификатах живёт не в CN, а в SAN. Смотреть
/// только на CN — верный способ обвинить честный сайт в подмене: у
/// `ya.ru`, например, CN = `*.yandex.by`, а в SAN лежит сам `ya.ru`.
library;

import 'dart:typed_data';

/// Возвращает DNS-имена из расширения subjectAltName.
///
/// Пустой список означает «SAN не найден или сертификат не разобран» — это
/// повод не делать выводов о подмене, а не повод объявить подмену.
List<String> parseSubjectAltNames(Uint8List der) {
  try {
    final certificate = _Der(der).readElement(); // Certificate ::= SEQUENCE
    final tbs = certificate.content.readElement(); // tbsCertificate
    if (tbs.tag != 0x30) return const [];

    // Пропускаем поля tbsCertificate до расширений: serialNumber, signature,
    // issuer, validity, subject, subjectPublicKeyInfo. Номер версии [0] —
    // отдельный элемент, если он есть.
    final first = tbs.content.readElement();
    final fieldsToSkip = first.tag == 0xa0 ? 6 : 5;
    for (var i = 0; i < fieldsToSkip; i++) {
      tbs.content.readElement();
    }

    // Дальше могут идти уникальные идентификаторы, а затем [3] extensions.
    while (tbs.content.hasMore) {
      final next = tbs.content.readElement();
      if (next.tag == 0xa3) return _parseExtensions(next);
    }
  } catch (_) {
    return const [];
  }
  return const [];
}

/// Разбирает [extensions] и достаёт DNS-имена.
List<String> _parseExtensions(_DerElement extensions) {
  final out = <String>[];
  // [3] EXPLICIT Extensions ::= SEQUENCE OF Extension — внутри ещё одна
  // обёртка SEQUENCE, её нужно снять, прежде чем читать сами расширения.
  final wrapper = extensions.content.readElement();
  final sequence = wrapper.content;
  while (sequence.hasMore) {
    final extension = sequence.readElement();
    if (extension.tag != 0x30) continue;

    final oid = extension.content.readElement();
    if (oid.tag != 0x06) continue;
    // 2.5.29.17 — subjectAltName
    if (!_isSubjectAltName(oid.content.bytes)) continue;

    var value = extension.content.readElement();
    if (value.tag == 0x01) {
      // critical BOOLEAN
      value = extension.content.readElement();
    }
    if (value.tag != 0x04) continue;

    final names = _Der(value.content.bytes).readElement().content;
    while (names.hasMore) {
      final name = names.readElement();
      if (name.tag == 0x82) {
        // dNSName [2] IMPLICIT IA5String
        out.add(String.fromCharCodes(name.content.bytes));
      }
    }
  }
  return out;
}

bool _isSubjectAltName(Uint8List oid) =>
    oid.length == 3 && oid[0] == 0x55 && oid[1] == 0x1d && oid[2] == 0x11;

/// Минимальный обход DER-структуры.
class _Der {
  _Der(this.bytes);

  final Uint8List bytes;
  int pos = 0;

  bool get hasMore => pos < bytes.length;

  /// Читает очередной элемент: тег и его содержимое.
  _DerElement readElement() {
    if (pos + 2 > bytes.length) {
      throw const FormatException('Обрыв DER-структуры');
    }
    final tag = bytes[pos++];
    var length = bytes[pos++];
    if (length & 0x80 != 0) {
      final count = length & 0x7f;
      if (count == 0 || count > 4) {
        throw const FormatException('Некорректная длина DER');
      }
      length = 0;
      for (var i = 0; i < count; i++) {
        length = (length << 8) | bytes[pos++];
      }
    }
    if (pos + length > bytes.length) {
      throw const FormatException('Обрыв DER-структуры');
    }
    final content = _Der(bytes.sublist(pos, pos + length));
    pos += length;
    return _DerElement(tag, content);
  }
}

class _DerElement {
  const _DerElement(this.tag, this.content);

  final int tag;
  final _Der content;
}
