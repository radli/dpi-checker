/// Разбор вывода системных утилит: смешанные кодировки Windows.
library;

import 'dart:convert';
import 'dart:io';

/// Разбирает вывод команды в текст.
///
/// Консольные программы Windows (`ping`, `tracert`, `nslookup`) пишут не в
/// UTF-8, и в одном потоке могут оказаться **разные кодировки**:
///
/// - собственные подписи утилиты («Обмен пакетами с …», «Сервер:») — в
///   однобайтовой кодировке: CP1251 (системная, ANSI) или CP866 (консольная,
///   OEM);
/// - имена и адреса, полученные по сети, — байт в байт, то есть в том виде,
///   в каком их прислал сервер (для кириллических доменов это UTF-8).
///
/// Поэтому поток разбирается по участкам: ASCII идёт как есть, а каждый
/// участок из «не-ASCII» байтов разбирается отдельно — всеми возможными
/// кодировками, после чего выбирается самый правдоподобный вариант.
///
/// Две подробности, без которых разбор путается:
///
/// - **Одна однобайтовая таблица на весь вывод.** Короткие участки вроде
///   «число» или «с» обе таблицы читают одинаково правдоподобно («число» и
///   «зибла»), и по одному участку не различить, какая кодировка настоящая.
///   Решение принимается по всему выводу сразу: там, где есть буквы вроде
///   «р» или «т» (в CP866 это 0xE0–0xEF), видна та таблица, которой
///   соответствует весь поток.
/// - **Таблица CP866 без дыр.** В ней кириллица лежит в 0x80–0x9F (заглавные)
///   и 0xA0–0xAF (строчные а–п), а 0xE0–0xEF — это р–я. Если этот диапазон
///   не разобрать, буквы «р», «с», «т», «у», «ы» превращаются в «Ð», «á»,
///   «â» — именно так выглядел испорченный отчёт на Windows.
///
/// Разбор не зависит от локали машины: одна и та же таблица даёт один и тот
/// же текст.
String decodeConsoleOutput(List<int> bytes) {
  if (bytes.isEmpty) return '';

  final parts = <_Part>[];
  var index = 0;
  while (index < bytes.length) {
    if (bytes[index] < 0x80) {
      final start = index;
      while (index < bytes.length && bytes[index] < 0x80) {
        index++;
      }
      parts.add(_Part.literal(bytes.sublist(start, index)));
      continue;
    }

    final start = index;
    while (index < bytes.length && bytes[index] >= 0x80) {
      index++;
    }
    parts.add(_Part.run(bytes.sublist(start, index)));
  }

  // UTF-8 читаем сразу там, где он выглядит правдоподобнее однобайтовой
  // таблицы; остальные участки разбираем одной таблицей на весь вывод.
  final singleByte = <_Part>[];
  for (final part in parts) {
    final run = part.run;
    if (run == null) continue;

    final utf8 = _tryUtf8(run);
    final single = _bestSingle(run);
    if (utf8 != null && _compare(utf8, single) >= 0) {
      part.text = utf8;
    } else {
      singleByte.add(part);
    }
  }

  var cp866Score = 0;
  var cp1251Score = 0;
  var cp866Vowels = 0;
  var cp1251Vowels = 0;
  for (final part in singleByte) {
    final cp866 = _decodeCp866(part.run!);
    final cp1251 = _decodeCp1251(part.run!);
    cp866Score += _score(cp866);
    cp1251Score += _score(cp1251);
    cp866Vowels += _vowels(cp866);
    cp1251Vowels += _vowels(cp1251);
  }
  // При равных оценках выбираем CP866: консольные утилиты Windows пишут
  // именно в ней (OEM), а не в ANSI.
  final useCp866 = cp866Score > cp1251Score ||
      (cp866Score == cp1251Score && cp866Vowels >= cp1251Vowels);

  for (final part in singleByte) {
    final run = part.run!;
    final text = useCp866 ? _decodeCp866(run) : _decodeCp1251(run);
    // Если кириллицы не получилось — показываем системную кодировку: это
    // обычный латинский текст.
    part.text = _score(text) > 0 ? text : _decodeSystem(run);
  }

  final buffer = StringBuffer();
  for (final part in parts) {
    buffer.write(part.text);
  }
  return buffer.toString();
}

/// Часть потока: либо готовый ASCII-текст, либо участок из «не-ASCII» байтов.
class _Part {
  _Part.literal(List<int> bytes)
      : text = String.fromCharCodes(bytes),
        run = null;
  _Part.run(this.run) : text = null;

  /// Готовый текст части: у ASCII — сразу, у участка — после разбора.
  String? text;

  /// Байты участка из «не-ASCII»; для ASCII-текста — null.
  final List<int>? run;
}

/// Лучший из однобайтовых вариантов разбора участка.
String _bestSingle(List<int> run) {
  final cp866 = _decodeCp866(run);
  final cp1251 = _decodeCp1251(run);
  return _compare(cp866, cp1251) >= 0 ? cp866 : cp1251;
}

/// Сравнение двух вариантов разбора: сначала правдоподобие, потом гласные.
///
/// «чшср» — не слово, а «число» — слово: в русском тексте гласных заметно
/// больше, чем в случайном наборе букв. Это помогает выбрать кодировку,
/// когда обе таблицы дают одинаково правдоподобную кириллицу.
int _compare(String left, String right) {
  final byScore = _score(left).compareTo(_score(right));
  if (byScore != 0) return byScore;
  return _vowels(left).compareTo(_vowels(right));
}

/// Число гласных в тексте.
int _vowels(String text) {
  const vowels = {
    'а', 'е', 'ё', 'и', 'о', 'у', 'ы', 'э', 'ю', 'я', //
    'А', 'Е', 'Ё', 'И', 'О', 'У', 'Ы', 'Э', 'Ю', 'Я',
  };

  var count = 0;
  for (final rune in text.runes) {
    if (vowels.contains(String.fromCharCode(rune))) count++;
  }
  return count;
}

/// Разбирает байты как UTF-8. Возвращает null, если байты не UTF-8.
String? _tryUtf8(List<int> bytes) {
  try {
    return const Utf8Decoder().convert(bytes);
  } on FormatException {
    return null;
  }
}

/// Разбирает байты в системной кодировке процесса.
String _decodeSystem(List<int> bytes) {
  try {
    return const SystemEncoding().decoder.convert(bytes);
  } catch (_) {
    // Кодек не смог разобрать байты — показываем как есть.
    return String.fromCharCodes(bytes);
  }
}

/// Кириллица в кодовой странице 1251 (ANSI): 0xC0–0xDF — заглавные,
/// 0xE0–0xFF — строчные.
String _decodeCp1251(List<int> bytes) {
  const upper = 'АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ';
  const lower = 'абвгдежзийклмнопрстуфхцчшщъыьэюя';

  final buffer = StringBuffer();
  for (final byte in bytes) {
    if (byte < 0x80) {
      buffer.writeCharCode(byte);
    } else if (byte == 0xA8) {
      buffer.writeCharCode(0x401); // Ё
    } else if (byte == 0xB8) {
      buffer.writeCharCode(0x451); // ё
    } else if (byte >= 0xC0 && byte <= 0xDF) {
      buffer.writeCharCode(upper.codeUnitAt(byte - 0xC0));
    } else if (byte >= 0xE0) {
      buffer.writeCharCode(lower.codeUnitAt(byte - 0xE0));
    } else {
      // 0x80–0xBF: в CP1251 там пунктуация и редкие буквы — оставляем как есть.
      buffer.writeCharCode(byte);
    }
  }
  return buffer.toString();
}

/// Кириллица в кодовой странице 866 (OEM):
///
/// - 0x80–0x9F — заглавные А–Я;
/// - 0xA0–0xAF — строчные а–п;
/// - 0xB0–0xDF — псевдографика;
/// - 0xE0–0xEF — строчные р–я;
/// - 0xF0 и дальше — Ё, ё и украинские Є, є, Ї, ї, Ў, ў.
String _decodeCp866(List<int> bytes) {
  const upper = 'АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ';
  const lower = 'абвгдежзийклмнопрстуфхцчшщъыьэюя';

  final buffer = StringBuffer();
  for (final byte in bytes) {
    if (byte < 0x80) {
      buffer.writeCharCode(byte);
    } else if (byte <= 0x9F) {
      buffer.writeCharCode(upper.codeUnitAt(byte - 0x80));
    } else if (byte <= 0xAF) {
      buffer.writeCharCode(lower.codeUnitAt(byte - 0xA0));
    } else if (byte <= 0xDF) {
      // Псевдографика — оставляем как есть.
      buffer.writeCharCode(byte);
    } else if (byte <= 0xEF) {
      buffer.writeCharCode(lower.codeUnitAt(byte - 0xE0 + 16));
    } else {
      switch (byte) {
        case 0xF0:
          buffer.writeCharCode(0x401); // Ё
        case 0xF1:
          buffer.writeCharCode(0x451); // ё
        case 0xF2:
          buffer.writeCharCode(0x404); // Є
        case 0xF3:
          buffer.writeCharCode(0x454); // є
        case 0xF4:
          buffer.writeCharCode(0x407); // Ї
        case 0xF5:
          buffer.writeCharCode(0x457); // ї
        case 0xF6:
          buffer.writeCharCode(0x40E); // Ў
        case 0xF7:
          buffer.writeCharCode(0x45E); // ў
        default:
          // Остальное — оставляем как есть.
          buffer.writeCharCode(byte);
      }
    }
  }
  return buffer.toString();
}

/// Оценка правдоподобия разбора.
///
/// Обычная кириллица — хорошо; кракозябры вида «РџСЂРЎ» (кириллица в
/// неправильных позициях) и латиница с диакритикой («Êðåëàåòь») — плохо.
int _score(String text) {
  var score = 0;
  for (final rune in text.runes) {
    if (rune < 0x80) continue; // ASCII ничего не говорит о кодировке.
    if (rune == 0xFFFD) {
      score -= 3; // Знак замены: байты не разобрались.
    } else if (rune >= 0x410 && rune <= 0x44F) {
      score += 2; // А-Я, а-я: обычная кириллица.
    } else if (rune == 0x401 || rune == 0x451) {
      score += 2; // Ё, ё.
    } else if (rune >= 0x400 && rune < 0x410) {
      score -= 3; // Ѐ-Џ: кириллица не на своём месте.
    } else if (rune >= 0x450 && rune < 0x460) {
      score -= 3; // ѐ-џ: то же.
    } else if (rune >= 0x460 && rune < 0x500) {
      score -= 1; // Старинные буквы.
    } else {
      // Прочий «не-ASCII»: латиница с диакритикой или управляющие символы —
      // признак того, что кодировка выбрана неверно.
      score -= 1;
    }
  }
  return score;
}
