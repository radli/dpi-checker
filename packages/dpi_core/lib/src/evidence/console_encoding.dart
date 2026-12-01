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
/// Разбор не зависит от локали машины: одна и та же таблица даёт один и тот
/// же текст.
String decodeConsoleOutput(List<int> bytes) {
  if (bytes.isEmpty) return '';

  final buffer = StringBuffer();
  var index = 0;
  while (index < bytes.length) {
    if (bytes[index] < 0x80) {
      buffer.writeCharCode(bytes[index]);
      index++;
      continue;
    }

    // Участок — подряд идущие байты выше 0x7F.
    final start = index;
    while (index < bytes.length && bytes[index] >= 0x80) {
      index++;
    }
    buffer.write(_decodeRun(bytes.sublist(start, index)));
  }
  return buffer.toString();
}

/// Разбирает участок из «не-ASCII» байтов.
///
/// Участок может быть записан в UTF-8 (кириллическое имя домена из ответа
/// DNS) или в одной из однобайтовых кодировок. Все варианты разбираются и
/// выбирается тот, который выглядит как настоящий текст: с обычной кириллицей
/// вместо кракозябр.
String _decodeRun(List<int> run) {
  final utf8 = _tryUtf8(run);
  final candidates = <String>[
    if (utf8 != null) utf8,
    _decodeSystem(run),
    _decodeCp1251(run),
    _decodeCp866(run),
  ];

  var best = candidates.first;
  var bestScore = _score(best);
  for (final candidate in candidates.skip(1)) {
    final score = _score(candidate);
    if (score > bestScore) {
      best = candidate;
      bestScore = score;
    }
  }

  // Если кириллицы нет ни в одном варианте — показываем системную кодировку:
  // это обычный латинский текст.
  if (bestScore <= 0) return _decodeSystem(run);

  return best;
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
  const upper = 'АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ'; // 0xC0–0xDF
  const lower = 'абвгдежзийклмнопрстуфхцчшщъыьэюя'; // 0xE0–0xFF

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

/// Кириллица в кодовой странице 866 (OEM): 0x80–0x9F — заглавные,
/// 0xA0–0xBF — строчные.
String _decodeCp866(List<int> bytes) {
  const upper = 'АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ'; // 0x80–0x9F
  const lower = 'абвгдежзийклмнопрстуфхцчшщъыьэюя'; // 0xA0–0xBF

  final buffer = StringBuffer();
  for (final byte in bytes) {
    if (byte < 0x80) {
      buffer.writeCharCode(byte);
    } else if (byte <= 0x9F) {
      buffer.writeCharCode(upper.codeUnitAt(byte - 0x80));
    } else if (byte <= 0xBF) {
      buffer.writeCharCode(lower.codeUnitAt(byte - 0xA0));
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
          // Псевдографика и прочее — оставляем как есть.
          buffer.writeCharCode(byte);
      }
    }
  }
  return buffer.toString();
}

/// Оценка правдоподобия разбора.
///
/// Обычная кириллица — хорошо; кракозябры вида «РџСЂРЎ» (кириллица в
/// неправильных позициях) и латиница с диакритикой («Êðåëàåòü») — плохо.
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
