import 'dart:convert';
import 'dart:typed_data';

import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

/// Настоящий сертификат ya.ru (GlobalSign, действует до 04.10.2027).
///
/// Важен он из-за CN: в subject указано `*.yandex.by`, а сам домен `ya.ru`
/// живёт только в subjectAltName. Смотреть на CN — верный способ обвинить
/// честный сайт в подмене сертификата.
const _yaRuCertificate =
    'MIIFMzCCBLmgAwIBAgIMI1i6VpJoC69mE9oFMAoGCCqGSM49BAMDMFQxCzAJBgNVBAYTAkJFMRkw'
    'FwYDVQQKExBHbG9iYWxTaWduIG52LXNhMSowKAYDVQQDEyFHbG9iYWxTaWduIEdDQyBFNDYgT1Yg'
    'VExTIENBIDIwMjUwHhcNMjYxMDA1MTcwNjA4WhcNMjcwNDA0MjA1OTU5WjBaMQswCQYDVQQGEwJS'
    'VTEPMA0GA1UECBMGTW9zY293MQ8wDQYDVQQHEwZNb3Njb3cxEzARBgNVBAoTCllBTkRFWCBMTEMx'
    'FDASBgNVBAMMCyoueWFuZGV4LmJ5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7p0WmDPHFtiR'
    '1HKyuZfOLl1ZifmSqjOCuy7fllNnU4DUond9/R0tClyfmsq05Lwrm7MZEST9nJQy5RFucyc4B6OC'
    'A2kwggNlMA4GA1UdDwEB/wQEAwIHgDAMBgNVHRMBAf8EAjAAMIGVBggrBgEFBQcBAQSBiDCBhTBH'
    'BggrBgEFBQcwAoY7aHR0cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQvZ3NnY2NlNDZv'
    'dnRsc2NhMjAyNS5jcnQwOgYIKwYBBQUHMAGGLmh0dHA6Ly9vY3NwLmdsb2JhbHNpZ24uY29tL2dz'
    'Z2NjZTQ2b3Z0bHNjYTIwMjUwEwYDVR0gBAwwCjAIBgZngQwBAgIwQgYDVR0fBDswOTA3oDWgM4Yx'
    'aHR0cDovL2NybC5nbG9iYWxzaWduLmNvbS9nc2djY2U0Nm92dGxzY2EyMDI1LmNybDB9BgNVHREE'
    'djB0ggsqLnlhbmRleC5ieYIKeWFuZGV4LmNvbYIMKi55YW5kZXguY29tghZ4bi0tZDFhY3BqeDNm'
    'LnhuLS1wMWFpghgqLnhuLS1kMWFjcGp4M2YueG4tLXAxYWmCBXlhLnJ1ggcqLnlhLnJ1ggl5YW5k'
    'ZXguYnkwHwYDVR0jBBgwFoAUKpR/x+B3vPOUKoAUVqeAhzjNSrIwEwYDVR0lBAwwCgYIKwYBBQUH'
    'AwEwHQYDVR0OBBYEFLQXUAo8nvT/o7buT0MjpLgglPXeMIIBfgYKKwYBBAHWeQIEAgSCAW4EggFq'
    'AWgAdQAcn2gs6frwRWlQ+BuWiofd2zIQ2EzmyLLjglJKxM9ZnwAAAaENB7ZUAAAEAwBGMEQCIFgO'
    'kRhLtadIJSQIrKg6k8flviZ6I9jZ7OfM+yNI2kYvAiBfzjd38iLdZoShPRtnkxmDBZPHCZ//39aB'
    'cU5803HE3QB3AExj3JjlnB2riPYeij3ero+rRKM3e1+blMP7oZz8wb4mAAABoQ0HtkEAAAQDAEgw'
    'RgIhAMcX++M+OEUBKIyCjZc7aR/shb4axAuyGAJXYlSUAx13AiEAmrHl+TwkrIcVsaqVgEHswv/w'
    'zsSN5qF8Yr5ZyHJPQO4AdgBgTJqven93XwHUBvySDciZ6wscffjJUhv6+hd3O5eLyQAAAaENB7WZ'
    'AAAEAwBHMEUCIDBprdoHVDWG/Sz0Sl8c0ZtL7MhkbBjFlg0L3SFkm1vHAiEA9z4Fgov9E9xmxKD7'
    'hlwACHC2KlJw6h6u4US64jsvDoUwCgYIKoZIzj0EAwMDaAAwZQIxANcb3fcr0WdGvTnzD/TtDLqe'
    'I1s6UKu//WUg9tnaq9+TOCjtMKw6qwJYcgb2HUixhgIwUzAITs2h0yrRA4QhRRfWCTbaj6yHRt+H'
    'NC1JXQu1pvRQ0/A85FjdKIZBRVXViRL4';

void main() {
  final der = base64.decode(_yaRuCertificate);

  group('Имена в сертификате', () {
    test('subjectAltName разбирается', () {
      final names = parseSubjectAltNames(der);

      expect(names, contains('ya.ru'));
      expect(names, contains('*.yandex.by'));
      expect(names, contains('yandex.com'));
    });

    test('мусорный DER не роняет разбор', () {
      expect(parseSubjectAltNames(Uint8List.fromList([1, 2, 3])), isEmpty);
    });
  });

  group('Совпадение имени домена', () {
    TlsResult result({List<String> sans = const [], String? subject}) {
      return TlsResult(
        host: 'ya.ru',
        sniMode: SniMode.real,
        success: true,
        subject: subject,
        sanNames: sans,
      );
    }

    test('SAN важнее CN: CN чужой, но домен есть в SAN', () {
      final r = result(
        sans: ['*.yandex.by', 'yandex.com', 'ya.ru'],
        subject: '/CN=*.yandex.by',
      );

      expect(r.subjectMatches('ya.ru'), isTrue);
    });

    test('в SAN домена нет — это несовпадение', () {
      final r = result(sans: ['*.yandex.by'], subject: '/CN=*.yandex.by');

      expect(r.subjectMatches('ya.ru'), isFalse);
    });

    test('wildcard покрывает один домен, а не два', () {
      final r = result(sans: ['*.example.com']);

      expect(r.subjectMatches('a.example.com'), isTrue);
      expect(r.subjectMatches('a.b.example.com'), isFalse);
      expect(r.subjectMatches('example.com'), isFalse);
    });
  });
}
