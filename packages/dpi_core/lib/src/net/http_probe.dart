/// HTTP-проба: код ответа, цепочка редиректов, тело и распознавание заглушки.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../model/net_models.dart';

/// Признаки страницы-заглушки российских операторов и фильтров.
///
/// Конфигурация сборки может дополнять этот список — см. [CheckerConfig].
const defaultBlockPageMarkers = <String, String>{
  'доступ ограничен': 'страница «Доступ ограничен»',
  'доступ к информационному ресурсу ограничен':
      'страница РКН «Доступ ограничен»',
  'заблокирован по решению': 'заглушка РКН',
  'реестр запрещённых сайтов': 'заглушка РКН',
  'rkn': 'заглушка РКН',
  'restricted access': 'страница «Restricted access»',
  'access denied': 'страница «Access denied»',
  'blocked by': 'страница «Blocked by …»',
  'website is blocked': 'страница блокировки',
  'this domain is blocked': 'страница блокировки',
  'доступ к сайту ограничен': 'заглушка оператора',
  'запрещён': 'заглушка оператора',
};

/// Выполняет HTTP GET и собирает детали ответа.
Future<HttpResult> probeHttp(
  String url, {
  Duration timeout = const Duration(seconds: 12),
  int maxRedirects = 5,
  int bodyLimit = 64 * 1024,
  String? userAgent,
  Map<String, String> blockPageMarkers = defaultBlockPageMarkers,
}) async {
  final sw = Stopwatch()..start();
  var current = url;
  final redirects = <String>[];

  // Клиент один на всю цепочку: cookie с промежуточного редиректа нужны
  // следующему запросу (так работают защиты от ботов).
  final client = HttpClient()
    ..connectionTimeout = timeout
    ..userAgent = userAgent ?? 'Mozilla/5.0 (compatible; DPI-Checker/0.1)';

  HttpClientResponse? response;
  try {
    for (var i = 0; i <= maxRedirects; i++) {
      // Редиректы разбираем сами, а не отдаём клиенту: сам факт редиректа
      // важен для разбора блокировок, а приход «по умолчанию» теряется и
      // обрывается ошибкой, если сервер редиректит на себя.
      final request = await client.getUrl(Uri.parse(current)).timeout(timeout)
        ..followRedirects = false;
      response = await request.close().timeout(timeout);
      final ttfb = sw.elapsed;

      final status = response.statusCode;
      final headers = <String, String>{
        for (final name in [
          'content-type',
          'server',
          'location',
          'content-length'
        ])
          if (response.headers.value(name) != null)
            name: response.headers.value(name)!,
      };

      final location = response.headers.value('location');
      if (status >= 300 && status < 400 && location != null) {
        final next = Uri.parse(current).resolve(location).toString();
        redirects.add('$current → $next');

        // Сервер отвечает на тот же адрес (частая защита от ботов) — его ответ
        // и есть результат, идти по нему снова бессмысленно.
        // Такой же повтор дальше по цепочке — уже зацикливание: продолжаем
        // до лимита, чтобы честно сказать «слишком много редиректов».
        if (next == current && redirects.length == 1) {
          current = next;
        } else {
          await response.drain<void>();
          current = next;
          continue;
        }
      }

      final body = await _readBody(response, bodyLimit);
      sw.stop();

      return HttpResult(
        url: url,
        statusCode: status,
        finalUrl: current,
        redirects: redirects,
        headers: headers,
        bodySnippet: body,
        bodyLength: body.length,
        timeToFirstByte: ttfb,
        totalTime: sw.elapsed,
        blockPageMarker: detectBlockPage(body, headers, blockPageMarkers),
      );
    }

    sw.stop();
    return HttpResult(
      url: url,
      finalUrl: current,
      redirects: redirects,
      error: 'Слишком много редиректов (>$maxRedirects)',
      totalTime: sw.elapsed,
    );
  } on SocketException catch (e) {
    sw.stop();
    return HttpResult(
      url: url,
      finalUrl: current,
      redirects: redirects,
      error: e.message,
      timeToFirstByte: sw.elapsed,
      totalTime: sw.elapsed,
    );
  } on TimeoutException {
    sw.stop();
    return HttpResult(
      url: url,
      finalUrl: current,
      redirects: redirects,
      error: 'Таймаут ${timeout.inMilliseconds} мс',
      timeToFirstByte: sw.elapsed,
      totalTime: sw.elapsed,
    );
  } catch (e) {
    sw.stop();
    return HttpResult(
      url: url,
      finalUrl: current,
      redirects: redirects,
      error: '$e',
      timeToFirstByte: sw.elapsed,
      totalTime: sw.elapsed,
    );
  } finally {
    client.close();
  }
}

Future<String> _readBody(HttpClientResponse response, int limit) async {
  final bytes = <int>[];
  await for (final chunk in response) {
    bytes.addAll(chunk);
    if (bytes.length >= limit) break;
  }
  final text = utf8.decode(bytes, allowMalformed: true);
  return text.length > 400 ? text.substring(0, 400) : text;
}

/// Ищет в теле ответа признаки страницы-заглушки.
String? detectBlockPage(
  String? body,
  Map<String, String> headers, [
  Map<String, String> markers = defaultBlockPageMarkers,
]) {
  if (body == null || body.isEmpty) return null;
  final lower = body.toLowerCase();
  for (final entry in markers.entries) {
    if (lower.contains(entry.key)) return entry.value;
  }
  return null;
}
