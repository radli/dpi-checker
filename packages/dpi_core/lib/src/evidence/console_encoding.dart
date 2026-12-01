/// Разбор вывода системных утилит: консольные кодировки Windows.
library;

import 'dart:convert';
import 'dart:io';

/// Разбирает вывод команды в текст.
///
/// На Windows консольные программы (`nslookup`, `tracert`, `ipconfig`) пишут не
/// в UTF-8, а в кодировку консоли или системы. Русский текст из-за этого
/// превращался в «Êðåëàåòü» — в отчёте и в тексте обращения это выглядит как
/// поломанный вывод, а не как улика.
///
/// Порядок разбора:
///
/// 1. **UTF-8** — если байты валидны, значит утилита отдала UTF-8.
/// 2. **Кодировка по диапазону байтов.** В CP866 кириллица лежит в 0x80–0xBF
///    (консольная, OEM), а в CP1251 — в 0xC0–0xFF (системная, ANSI). По
///    тому, где оказались «не-ASCII» байты, понятно, какая это кодировка.
/// 3. **Системная кодировка** процесса — как запасной вариант.
///
/// Результат не зависит от локали машины: одна и та же таблица даёт один и тот
/// же текст.
String decodeConsoleOutput(List<int> bytes) {
  if (bytes.isEmpty) return '';

  // 1. UTF-8.
  try {
    return const Utf8Decoder().convert(bytes);
  } on FormatException {
    // Байты не UTF-8 — разбираем дальше.
  }

  final high = <int>[];
  for (final byte in bytes) {
    if (byte >= 0x80) high.add(byte);
  }
  if (high.isEmpty) return _decodeSystem(bytes);

  // 2. Кодировка по диапазону байтов.
  final oem = high.where((byte) => byte < 0xC0).length / high.length;
  if (oem >= 0.5) {
    final cp866 = _decodeCp866(bytes);
    if (_cyrillicShare(cp866) >= 0.25) return cp866;
  } else {
    final cp1251 = _decodeCp1251(bytes);
    if (_cyrillicShare(cp1251) >= 0.25) return cp1251;
  }

  // 3. Системная кодировка и оставшиеся варианты.
  final system = _decodeSystem(bytes);
  if (_cyrillicShare(system) >= 0.25) return system;

  final cp866 = _decodeCp866(bytes);
  if (_cyrillicShare(cp866) >= 0.25) return cp866;

  final cp1251 = _decodeCp1251(bytes);
  if (_cyrillicShare(cp1251) >= 0.25) return cp1251;

  return system;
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

/// Кириллица в кодовой странице 1251 (ANSI): 0xC0–0xDF — заглавные,
/// 0xE0–0xFF — строчные.
String _decodeCp1251(List<int> bytes) {
  const upper = 'АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ'; // 0xC0–0xDF
  const lower = 'абвгдежзийклмнопрстуфхцчшщъыьэюя'; // 0xE0–0xFF

  final buffer = StringBuffer();
  for (final byte in bytes) {
    if (byte < 0x80) {
      buffer.writeCharCode(byte);
    } else if (byte <= 0xDF) {
      buffer.writeCharCode(upper.codeUnitAt(byte - 0xC0));
    } else if (byte <= 0xFF) {
      buffer.writeCharCode(lower.codeUnitAt(byte - 0xE0));
    } else {
      buffer.writeCharCode(byte);
    }
  }
  return buffer.toString();
}

/// Доля кириллических букв среди «не-ASCII» символов текста.
double _cyrillicShare(String text) {
  var high = 0;
  var cyrillic = 0;
  for (final rune in text.runes) {
    if (rune < 0x80) continue;
    high++;
    final isUpper = rune >= 0x410 && rune <= 0x44F;
    final isLower = rune >= 0x450 && rune <= 0x45F;
    final isExtra = rune == 0x401 ||
        rune == 0x451 ||
        rune == 0x404 ||
        rune == 0x454 ||
        rune == 0x407 ||
        rune == 0x457 ||
        rune == 0x40E ||
        rune == 0x45E;
    if (isUpper || isLower || isExtra) cyrillic++;
  }
  if (high == 0) return 0;
  return cyrillic / high;
}
