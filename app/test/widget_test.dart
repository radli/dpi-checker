import 'package:dpi_checker/main.dart';
import 'package:dpi_checker/ui/stage_ladder.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  /// Загружает приложение и падает сразу, если при отрисовке было исключение.
  Future<void> pumpApp(WidgetTester tester) async {
    await tester.pumpWidget(const DpiCheckerApp());
    final exception = tester.takeException();
    expect(exception, isNull, reason: 'исключение при отрисовке: $exception');
  }

  testWidgets('показывает поле ввода и кнопку проверки', (tester) async {
    await pumpApp(tester);

    expect(find.text('DPI Checker'), findsOneWidget);
    expect(find.byType(TextField), findsOneWidget);
    expect(find.text('Проверить'), findsOneWidget);
  });

  testWidgets('переключатель языка меняет подписи RU → EN', (tester) async {
    await pumpApp(tester);

    expect(find.text('Проверить'), findsOneWidget);

    await tester.tap(find.byIcon(Icons.translate));
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(find.text('Check'), findsOneWidget);
    expect(find.text('Проверить'), findsNothing);
  });

  testWidgets('лестница этапов видна сразу', (tester) async {
    await pumpApp(tester);

    expect(find.byType(StageLadder), findsOneWidget);
    expect(find.text('DNS'), findsOneWidget);
    expect(find.text('TCP'), findsOneWidget);
    expect(find.text('TLS'), findsOneWidget);
    expect(find.text('HTTP'), findsOneWidget);
  });
}
