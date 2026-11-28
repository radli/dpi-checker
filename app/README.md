# DPI Checker — приложение

Flutter-оболочка над ядром [`packages/dpi_core`](../packages/dpi_core).

Приложение отвечает только за интерфейс: ввод адреса, запуск проверки, показ
лестницы этапов и текстового отчёта с доказательствами. Вся сетевая логика —
в ядре, которое тестируется обычным `dart test` без GUI.

```bash
flutter pub get
flutter run          # на подключённом устройстве или эмуляторе
flutter test         # widget-тесты
flutter build apk --release
```

Полная инструкция, требования и сборка под Windows/macOS/Android — в
[README репозитория](../README.md).
