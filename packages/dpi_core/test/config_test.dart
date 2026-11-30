import 'package:dpi_core/dpi_core.dart';
import 'package:test/test.dart';

void main() {
  group('Конфигурация', () {
    test('разбирается из JSON', () {
      final config = CheckerConfig.fromJson({
        'recommendations': {'enabled': true, 'includeBypass': false},
        'targets': ['a.ru', '  b.ru  '],
        'control': ['ya.ru'],
        'stubMarkers': ['единый реестр'],
        'attempts': 3,
        'cooldownSec': 60,
      });

      expect(config.targets, ['a.ru', 'b.ru']);
      expect(config.control, ['ya.ru']);
      expect(config.stubMarkers['единый реестр'], 'страница-заглушка');
      expect(config.attempts, 3);
      expect(config.cooldown, const Duration(seconds: 60));
      expect(config.recommendationsEnabled, isTrue);
      expect(config.includeBypassAdvice, isFalse);
    });

    test('пустой конфиг даёт безопасные значения по умолчанию', () {
      final config = CheckerConfig.fromJson({});

      expect(config.includeBypassAdvice, isFalse,
          reason: 'советы по обходу по умолчанию выключены');
      expect(config.recommendationsEnabled, isTrue);
      expect(config.targets, isEmpty);
      expect(config.control, isEmpty);
      expect(config.collectIpInfo, isFalse);
    });

    test('маркеры заглушки принимаются и списком, и объектом', () {
      final fromList = CheckerConfig.fromJson({
        'stubMarkers': ['Доступ ограничен'],
      });
      final fromMap = CheckerConfig.fromJson({
        'stubMarkers': {'доступ ограничен': 'заглушка РКН'},
      });

      expect(fromList.stubMarkers['доступ ограничен'], 'страница-заглушка');
      expect(fromMap.stubMarkers['доступ ограничен'], 'заглушка РКН');
    });

    test('copyWith меняет только списки', () {
      final config = const CheckerConfig(targets: ['a.ru'], control: ['ya.ru']);
      final updated = config.copyWith(targets: ['b.ru']);

      expect(updated.targets, ['b.ru']);
      expect(updated.control, ['ya.ru']);
      expect(updated.includeBypassAdvice, config.includeBypassAdvice);
    });

    test('SiteCheckOptions собираются из конфига', () {
      final config = CheckerConfig.fromJson({
        'dnsTimeoutMs': 1234,
        'controlDomain': 'ya.ru',
        'stubMarkers': {'единый реестр': 'заглушка РКН'},
      });
      final options = SiteCheckOptions.fromConfig(config);

      expect(options.dnsTimeout, const Duration(milliseconds: 1234));
      expect(options.controlDomain, 'ya.ru');
      expect(options.blockPageMarkers['единый реестр'], 'заглушка РКН');
      expect(options.blockPageMarkers['rkn'], isNotNull,
          reason: 'встроенные маркеры остаются');
    });
  });
}
