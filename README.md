# DPI Checker

> Диагностика доступности сайта, DNS и блокировок — с вердиктом и доказательствами.
> Windows · macOS · Android · одна кодовая база.

**DPI Checker** проверяет, открывается ли сайт **из вашего канала**, и объясняет, **что именно**
мешает: подмена DNS, фильтрация по имени домена (SNI), RST-инъекция, страница-заглушка,
перехват TLS. Приложение ничего не публикует и ничего не проксирует — только измеряет.

<details>
<summary>English summary</summary>

**DPI Checker** diagnoses site availability, DNS spoofing and DPI-based blocking from your own
network path. It runs a DNS → TCP → TLS(SNI) → HTTP pipeline, compares the system resolver against
public resolvers and a DoH reference, and classifies the failure (DNS hijack, SNI filtering, RST
injection, block page, TLS interception) with concrete evidence and a confidence level.
Built with Flutter for Windows, macOS and Android. Measurement only — not a circumvention tool.

</details>

---

## Возможности

| Модуль | Что делает |
|---|---|
| **Проверка списка** | Единственный способ проверки: домены из списка, свои добавляются в тот же список. Прогон с таймингом каждой стадии `DNS → TCP → TLS(SNI) → HTTP`: видно, на каком шаге оборвалось |
| **Сводка по списку** | Сколько доступно, сколько заблокировано, работает ли контрольная группа; выбор домена из списка открывает подробности по нему |
| **Данные для провайдера** | Сбор фактических выводов `ping`, `traceroute`, `curl`, `dig`, `openssl` (на Windows — `curl.exe`) по выбранному домену и готовый текст обращения в РКН / ЦМУ ССОП / ГРЧЦ / провайдеру со списком всех недоступных доменов |
| **DNS** | Собственный DNS-клиент (RFC 1035, UDP + автопереход на TCP по флагу TC), сравнение системного резолвера с публичными и с DoH-эталоном |
| **DPI** | Дифференциальные SNI-пробы: настоящее имя / случайное имя / без SNI. Проба «без SNI» собирает ClientHello вручную — `dart:io` всегда подставляет имя, даже если передать адрес. Детект RST-инъекции, страниц-заглушек, MITM по сертификату |
| **Отчёт** | Текстовый отчёт с доказательствами — копируется в буфер обмена одним нажатием; выгрузка в `.txt`, `.md`, `.json` |
| **Языки** | Русский и английский, переключатель в шапке |

### Как ставится диагноз

Ключевой приём — **дифференциальные TLS-пробы**:

| Наблюдение | Вывод |
|---|---|
| TLS с настоящим именем падает, со случайным именем (или без SNI) — проходит | Фильтрация **по имени домена** (SNI) |
| TCP до всех адресов не отвечает, а контрольный сайт открывается | Блокировка **по IP** |
| TCP устанавливается, затем соединение сбрасывается | **RST-инъекция** |
| Системный DNS отдаёт `0.0.0.0` / приватный адрес / не отвечает, а DoH отдаёт нормально | **Подмена или блокировка DNS** |
| TTL системного резолвера отличается от эталонного | Ответ пришёл из другого источника |
| Сертификат выпущен государственным УЦ или не для того домена | **Перехват TLS (MITM)** |
| Тело ответа — блокировочная заглушка | **Страница-заглушка** |

Каждый вывод сопровождается **доказательствами** (конкретные значения, а не «что-то сломалось»)
и уровнем уверенности.

---

## Требования для разработки

| Компонент | Версия | Нужен для |
|---|---|---|
| **Flutter** | 3.50+ (stable) | всё |
| **Dart** | 3.14+ (идёт с Flutter) | ядро и тесты |
| **JDK** | 17+ | Android-сборка |
| **Android SDK** | platform 35, build-tools 35 | Android-сборка |
| **Android NDK** | 28.2.13676358 (`flutter.ndkVersion`) | Android-сборка |
| **Xcode** | 15+ | сборка под macOS |
| **CMake + Visual Studio 2022** | — | сборка под Windows |

> Версии зафиксированы под Flutter **3.50.1** (Dart 3.14.0) — на ней собираются
> CI-артефакты. Более новый Flutter 3.50+ тоже подходит.

### Установка (macOS)

```bash
# Flutter (тянет за собой Dart SDK)
brew install --cask flutter
# или вручную: https://docs.flutter.dev/get-started/install/macos/macos-install
#   → распаковать архив в ~/development/flutter

# Проверить окружение
flutter doctor -v

# JDK (или используйте JBR из Android Studio)
brew install --cask temurin@17
export JAVA_HOME=$(/usr/libexec/java_home -v 17)

# Android SDK + лицензии
sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;28.2.13676358"
yes | sdkmanager --licenses

# macOS-десктоп
xcodebuild -runFirstLaunch
sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer
```

### Установка (Windows)

```powershell
winget install --id Microsoft.VisualStudio.2022.Community -e   # + workload «Desktop development with C++»
winget install --id Git.Git -e
winget install --id OpenJDK.OpenJDK.17 -e
# Flutter: choco install flutter  или распаковать архив в C:\src\flutter
flutter doctor -v
```

### Установка (Linux)

```bash
sudo apt install -y clang cmake ninja-build pkg-config libgtk-3-dev liblzma-dev \
                    libstdc++-12-dev zlib1g-dev
git clone https://github.com/flutter/flutter.git -b stable ~/development/flutter
export PATH="$HOME/development/flutter/bin:$PATH"
flutter doctor -v
```

---

## Установка готовой сборки

Артефакты последнего релиза — на странице
[Releases](https://github.com/radli/dpi-checker/releases): `dpi-checker-macos.dmg`,
`dpi-checker-windows.zip`, `app-release.apk`.

В сами архивы (DMG и ZIP) кладётся короткая инструкция для пользователя —
`docs/README.md`: что делать с карантином, как обойти SmartScreen, куда жаловаться
при проблемах. Этот файл и есть то, что человек видит первым.

### macOS

1. Скачайте `dpi-checker-macos.dmg`, перетащите `dpi_checker.app` в «Программы».
2. Снимите карантин с установленного приложения:

   ```bash
   xattr -dr com.apple.quarantine /Applications/dpi_checker.app
   ```

Без второго шага macOS покажет «Apple не удалось подтвердить, что файл не содержит
вредоносного ПО…» и предложит только «Удалить».

Почему так: сборка не подписана Developer ID и не нотарифицирована, а карантин на
файл ставит браузер при скачивании. Пока нет подписи и нотаризации, Gatekeeper
предупреждает **всегда** — это политика Apple, а не дефект сборки. Снятие
карантина — единственный способ запустить приложение, скачанное браузером.

Если образ ещё не смонтирован, карантин можно снять с самого DMG — тогда
содержимое тома перестанет быть помеченным:

```bash
xattr -dr com.apple.quarantine ~/Downloads/dpi-checker-macos.dmg
```

Полностью убрать предупреждение при скачивании через браузер можно только
Developer ID-подписью и нотаризацией (Apple Developer Program, ~$99/год) — см.
раздел «Подпись».

### Windows

Скачайте `dpi-checker-windows.zip`, распакуйте и запустите `dpi_checker.exe`.
Без подписи Windows SmartScreen предупредит один раз — «Подробнее» → «Выполнить
в любом случае».

### Android

Установите `app-release.apk` на устройство. На Android сборка не подписана
ключом, поэтому при установке из файла система спросит разрешение — включите
«Установка из неизвестных источников» для браузера или файлового менеджера.

---

## Быстрый старт

```bash
git clone <url-репозитория> dpi-checker
cd dpi-checker

# Ядро (чистый Dart — быстро, без Flutter)
cd packages/dpi_core && dart pub get && dart test

# Приложение
cd ../../app && flutter pub get && flutter run
```

---

## Структура репозитория

```
dpi-checker/
├── packages/dpi_core/       # ЯДРО: чистый Dart, без Flutter
│   ├── lib/src/dns/         #   сборка/разбор DNS-пакетов, UDP/TCP, DoH, анализ аномалий
│   ├── lib/src/net/         #   TCP, TLS с разными SNI, HTTP-пробы
│   ├── lib/src/dpi/         #   классификатор: наблюдения → вердикт
│   ├── lib/src/model/       #   доменные модели
│   └── test/                #   юнит-тесты на мок-серверах (интернет не нужен)
├── app/                     # ПРИЛОЖЕНИЕ: Flutter (windows/macos/android)
│   ├── lib/l10n.dart        #   строки RU/EN
│   ├── lib/ui/              #   экраны и виджеты
│   └── test/                #   widget-тесты
├── .github/workflows/       # CI: тесты + сборки под 3 платформы, релиз по тегу
├── PLAN.md                  # план проекта и принятые решения
├── MARKET.md                # разбор рынка и конкурентов
├── LICENSE                  # MIT
└── CONTRIBUTING.md          # правила для контрибьюторов
```

**Почему так:** ядро не зависит от Flutter → тестируется обычным `dart test` за секунды,
переиспользуется на всех платформах и при желании превращается в CLI без переписывания.

---

## Конфигурация сборки

Значения по умолчанию лежат в `app/assets/config/default_config.json` и попадают
в сборку как ресурс. Пользователю файл не показывается: свой набор значений
задаётся в репозитории, а в интерфейсе редактируются только списки доменов.

```jsonc
{
  "recommendations": {
    "enabled": true,
    // Показывать ли советы «как обойти блокировку» (фрагментация TLS, ECH,
    // VPN, смена DNS). По умолчанию выключено: для техподдержки передавать
    // пользователям способы обхода небезопасно. В интерфейсе флага нет.
    "includeBypass": false
  },
  "targets": ["news.sportbox.ru", "matchtv.ru"],   // что проверять
  "control": ["ya.ru", "vk.com", "avito.ru"],       // контрольная группа
  "stubMarkers": { "единый реестр": "заглушка РКН" },
  "dnsTimeoutMs": 5000, "tcpTimeoutMs": 6000,
  "tlsTimeoutMs": 8000, "httpTimeoutMs": 12000,
  "commandTimeoutMs": 15000,
  "attempts": 2, "concurrency": 4, "cooldownSec": 300,
  "controlDomain": "example.com", "controlUrl": "https://example.com/",
  "evidence": { "ping": true, "traceroute": true, "collectIpInfo": false }
}
```

Что происходит при разных значениях:

| Ключ | Эффект |
|---|---|
| `recommendations.enabled: false` | Рекомендаций нет вообще |
| `recommendations.includeBypass: false` | Остаются только диагностические советы: обратиться к оператору, проверить роутер, приложить отчёт |
| `targets` / `control` | Списки доменов по умолчанию; в приложении их можно поправить |
| `stubMarkers` | Дополнительные признаки страницы-заглушки поверх встроенных |
| `cooldownSec` | Пауза между проверками, чтобы не провоцировать защиту от DDoS |
| `commandTimeoutMs` | Таймаут выполнения системной команды при сборе доказательств |
| `evidence.collectIpInfo` | Сбор внешнего IP/оператора/ASN для жалобы — выключен по умолчанию, сторонний сервис увидит адрес пользователя |

---

## Проверка списка доменов

Отдельного поля для адреса в приложении нет: проверяются домены из списка, а
свой ресурс пользователь добавляет в этот же список («Настроить списки» →
«Добавить домен», удаление — крестик у строки). Так адрес нельзя проверить
«мимо» списка, а список всегда остаётся в приложении и редактируется руками.

Кнопка «Проверить список» на главном экране прогоняет все домены из списка и
показывает сводку: сколько доступно, сколько заблокировано, сколько неясно и
не отвечает.

Как это устроено:

- **Контрольная группа проверяется первой.** Если контрольные домены не
  открываются, значит сеть неисправна целиком, и выводы по остальным доменам
  недостоверны — сводка так и пишет.
- **Параллелизм ограничен** (`concurrency`), чтобы не нагружать сеть и не
  спровоцировать защиту от DDoS у проверяемых ресурсов.
- **Проблемный хост проверяется повторно** (`attempts`): одноразовый сбой сети
  не должен попасть в отчёт как блокировка.
- **Пауза между прогонами** (`cooldownSec`) — не долбить ресурсы.

Каждый домен получает тот же вердикт, что и при одиночной проверке, со всеми
доказательствами.

**Выбор домена.** Нажатие на строку в сводке выбирает домен: ниже появляются
подробности проверки (диагноз, находки, DNS, TLS, HTTP) и раздел «Данные для
провайдера» для него. После прогона выбирается первый проблемный домен —
с него обычно и начинают. Кнопка «Проверить снова» перепроверяет только
выбранный домен.

---

## Данные для провайдера

Раздел «Данные для провайдера» превращает проверку в готовые материалы для
обращения. Приложение само выполняет системные утилиты и подставляет
**фактический вывод** — не пересказ, а то, что команды вернули на вашей
машине.

**Улики снимаются по одному домену** — по тому, который выбран в списке.
Технические выводы (`ping`, трассировка, `curl`, `dig`, `openssl`) относятся к
конкретному адресу, и смешивать их по нескольким доменам в один отчёт нельзя.
А вот **в обращении перечисляются все недоступные домены**: если не открылись
три ресурса, в письме будут все три с указанием, что с каждым случилось
(«фильтрация по SNI», «страница-заглушка», «не отвечает»), а подробные
результаты проверки — по выбранному домену. Тот же список попадает в
выгружаемый отчёт.

Что собирается:

| Утилита | Что показывает |
|---|---|
| `ping` | Достижимость узла и потери пакетов |
| `traceroute` / `tracert` | Путь до узла и где рвётся соединение |
| `dig` / `nslookup` | Ответ системного резолвера и публичного `1.1.1.1` — сравнение показывает фильтрацию на уровне DNS |
| `openssl s_client` / `curl` | TLS-рукопожатие с настоящим и с нейтральным SNI — разница означает фильтрацию по имени |
| `curl` | HTTP-запрос через системный DNS и, если известен адрес из эталонного резолвера, напрямую по этому адресу |

Дальше формируется текст обращения под каждого адресата: Роскомнадзор,
ЦМУ ССОП (`supervising@noc.gov.ru`), ГРЧЦ (`grfc@grfc.ru`) и провайдер связи.
Формулировки намеренно осторожные — «признаки фильтрации», а не утверждение
о блокировке. ФИО, адрес, телефон, e-mail и оператор подставляются из полей
в приложении; незаполненные остаются плейсхолдерами.

Отчёт выгружается в `.txt`, `.md` или `.json` — в каталог «Загрузки».

Важные ограничения:

- **На macOS `traceroute` требует прав администратора.** Приложение честно
  сообщает об ошибке и показывает команду, чтобы выполнить её вручную.
- **На Windows `openssl` обычно не установлен** — вместо него приложение
  использует встроенный `curl.exe` (входит в Windows 10 1803 и новее). Он
  умеет подключиться к нужному адресу, оставив в SNI нужное имя, поэтому
  проверка «настоящее имя против нейтрального» работает без установки чего
  либо. Если `curl.exe` тоже недоступен, приложение покажет команду, которую
  можно выполнить вручную.
- **На Android системных утилит нет** — вывод вставляется вручную.
- **Вывод консольных утилит на Windows приходит в кодировке консоли**
  (CP866 или CP1251), а не в UTF-8. Приложение разбирает обе и показывает
  русский текст нормально.
- **Внешний IP, оператор и ASN** собираются только по нажатию: сторонний
  сервис увидит ваш адрес. По умолчанию выключено (`evidence.collectIpInfo`).
- **В выводе могут быть личные данные** — локальное имя компьютера, имя
  пользователя, адрес шлюза, внутренние IP. Перед отправкой их стоит
  проверить.

---

## Разработка

```bash
# Форматирование и статический анализ
dart format packages/dpi_core app
cd packages/dpi_core && dart analyze && dart test      # ядро: 80 тестов
cd app && flutter analyze && flutter test              # приложение: widget-тесты

# Запуск на устройстве/эмуляторе
flutter run
```

Правила проекта:

- ядро не тянет Flutter, UI не содержит сетевой логики, сеть не знает про UI;
- каждая находка хранит **доказательство**, а не только вывод;
- тесты ядра работают на локальных мок-серверах — без интернета и без задержек.

---

## Сборка

```bash
cd app

flutter build apk --release        # Android → build/app/outputs/flutter-apk/
flutter build appbundle            # Android → AAB для Google Play
flutter build macos --release      # macOS  → build/macos/Build/Products/Release/
flutter build windows --release    # Windows → build/windows/x64/runner/Release/
```

Windows собирается только на Windows или в CI (`windows-latest`), macOS — на macOS или
`macos-15`.

### Подпись

```bash
# Android — keystore в переменных окружения (НЕ в репозитории)
export ANDROID_KEYSTORE=/path/to/upload-keystore.jks
export ANDROID_KEYSTORE_PASSWORD=…
export ANDROID_KEY_ALIAS=upload
export ANDROID_KEY_PASSWORD=…
flutter build apk --release

# macOS — подпись Developer ID, нотаризация и упаковка DMG.
# У flutter build macos нет флагов --codesign-identity и
# --notarization-key-profile: нотаризация делается отдельным скриптом.
cd app && flutter build macos --release && cd ..
MACOS_SIGNING_IDENTITY="Developer ID Application: Имя (TEAMID)" \
  bash tool/macos_release.sh
```

Скрипт `tool/macos_release.sh` делает всё по порядку, как требует Apple:

1. подписывает приложение **изнутри наружу** (фреймворки → сам `.app`) — иначе
   подпись контейнера затирает подпись вложенных фреймворков;
2. отправляет приложение в `notarytool` и прибивает тикет (`xcrun stapler staple`) —
   без тикета приложение не запустится у пользователя без интернета;
3. собирает DMG, внутри которого `.app` и симлинк `Applications → /Applications`
   (перетащить приложение в «Программы», а не искать папку вручную);
4. подписывает и нотаризует сам DMG.

Без `MACOS_SIGNING_IDENTITY` скрипт сделает **ad-hoc**-сборку: приложение запустится,
но macOS спросит подтверждение при первом запуске (см. «Возможные проблемы»).

Для нотаризации нужны credentials — один из двух вариантов:

| Способ | Переменные окружения |
|---|---|
| Ключ App Store Connect (`.p8`) | `MACOS_P8_PATH`, `MACOS_KEY_ID`, `MACOS_ISSUER_ID` |
| Профиль в связке ключей | `MACOS_NOTARY_PROFILE` — создаётся через `xcrun notarytool store-credentials` |

Сертификат Developer ID Application покупается вместе с Apple Developer Program
(~$99/год). Без него сборка остаётся ad-hoc, и macOS покажет Gatekeeper-предупреждение.

Секреты в GitHub Actions задаются через **Settings → Secrets and variables → Actions**:
`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`,
`ANDROID_KEY_PASSWORD`, `MACOS_CERTIFICATE`, `MACOS_CERTIFICATE_PASSWORD`, `MACOS_SIGNING_IDENTITY`,
`P8_KEY`, `P8_KEY_ID`, `P8_KEY_ISSUER_ID`.

`MACOS_CERTIFICATE` — это base64 от `.p12` с сертификатом Developer ID Application
(на macOS: `base64 -i cert.p12 > cert.b64`), `P8_KEY` — base64 от файла `.p8`.
Workflow `release.yml` сам импортирует сертификат, подписывает, нотарифицирует
и только потом собирает DMG.

### Проверка workflow-файлов

```bash
bash tool/lint_workflows.sh
```

Скрипт скачивает [actionlint](https://github.com/rhysd/actionlint) и проверяет
`.github/workflows/*.yml`. Нужен потому, что GitHub сообщает об ошибке в
workflow не как об упавшей джобе, а мгновенным падением всего прогона с нулём
джоб — причину видно только в аннотации прогона. Тот же линтер запускается
в `ci.yml` на каждом пуше.

---

## Возможные проблемы (Troubleshooting)

| Симптом | Причина и решение |
|---|---|
| `flutter: command not found` / SDK не найден | Flutter не в `PATH`. Добавьте каталог `bin` из SDK в `PATH` и перезапустите терминал |
| `No MaterialLocalizations found` при старте | Не подключены локализации. В `app/lib/main.dart` должен быть `localizationsDelegates: GlobalMaterialLocalizations.delegates` из `material_ui` |
| `SDK location not found` при Gradle-сборке | Создайте `app/android/local.properties` со строкой `sdk.dir=/путь/к/Android/Sdk` (файл в `.gitignore`) или задайте `ANDROID_HOME` |
| `NDK not installed` | `sdkmanager "ndk;28.2.13676358"` (версия = `flutter.ndkVersion`) |
| Gradle падает с `java.io.tmpdir` / `Permission denied` в `/var/folders` | Проблема прав на системный временный каталог. Задайте `TMPDIR` и `-Djava.io.tmpdir=<каталог>` в `org.gradle.jvmargs` |
| `The settings are not yet available for build` | Конфигурационный кэш Gradle мешает в изолированном окружении: `org.gradle.configuration-cache=false` |
| rsync: `Operation not permitted` при сборке Flutter | SDK Flutter установлен в read-only каталог — Flutter не может обновить артефакты движка. Перенесите SDK в каталог, куда можно писать, либо собирайте в CI |
| Тесты ядра падают на таймаутах | Нужен доступ к UDP/53 на localhost. Проверьте, что не запущен другой процесс на порту тестового мок-сервера |
| CI: джоба macOS отменяется сразу, без логов | Образ раннера выведен из эксплуатации (`macos-14`/Sonoma — с ноября 2026). Укажите живой образ: `macos-15` |
| CI: `sdkmanager: command not found` | `sdkmanager` не в `PATH` раннера. Ставить NDK вручную не нужно: `flutter.ndkVersion` подтягивает сам AGP (`android.builder.sdkDownload=true`) |
| CI: `Compress-Archive` падает при упаковке | Не создан каталог назначения. Перед `Compress-Archive` выполните `New-Item -ItemType Directory -Force` |
| Приложение на Android пишет «Блокировка DNS», хотя сайт открывается | Проверьте, что в `app/android/app/src/main/AndroidManifest.xml` есть `<uses-permission android:name="android.permission.INTERNET"/>`: без него release-сборка вообще не ходит в сеть, а любой DNS-запрос выглядит как «домен не резолвится». Flutter добавляет разрешение только в debug- и profile-манифесты |
| «Не удалось определить»: локальный DNS не отвечает | На Android проверьте Private DNS (DoT): если включён и указывает на заблокированный сервер, резолвинг не работает вообще. Также проверьте VPN — ему нужен собственный DNS |
| macOS: «Apple не удалось подтвердить, что файл … не содержит вредоносного ПО» и в диалоге только «Удалить» | Gatekeeper: приложение не подписано Developer ID и не нотарифицировано, а карантин на файл ставит браузер. Лечится снятием карантина — `xattr -dr com.apple.quarantine /Applications/dpi_checker.app`, либо разрешите запуск через Системные настройки → Конфиденциальность и безопасность → «Открыть всё равно» (подробности — в разделе «Установка готовой сборки»). Полностью убрать предупреждение можно Developer ID-подписью и нотаризацией (раздел «Подпись») |
| macOS: «… повреждён и не может быть открыт. Вы должны переместить его в Корзину» | Битная подпись бандла (чаще всего из-за того, что контейнер подписали раньше вложенных фреймворков). Пересоберите: `codesign --verify --deep --strict --verbose=2 <путь к .app>` покажет, что именно сломано |
| macOS: приложение запускается, но все домены «не отвечают» | App Sandbox без `com.apple.security.network.client`: исходящие сокеты дают «Operation not permitted». Проверьте `app/macos/Runner/Release.entitlements` — для этого приложения песочница выключена намеренно (оно запускает ping/traceroute/dig/openssl/curl) |
| macOS: `Could not find an option named "--codesign-identity"` | Таких флагов у `flutter build macos` нет. Подпись и нотаризация делаются скриптом `tool/macos_release.sh` |
| CI: релизный прогон падает мгновенно, без единой джобы | «Invalid workflow file» — GitHub не смог распарсить workflow и отказался его запускать. Точное место и текст ошибки — в аннотации прогона (вкладка Annotations). Частая причина — контекст `secrets` в условии шага: он доступен в `run`/`env`/`with`, но **не** в `if`. Проверьте локально: `bash tool/lint_workflows.sh` |

Локальные, машинно-специфичные настройки Gradle держите **вне репозитория** —
в `~/.gradle/gradle.properties` или в файле `GRADLE_USER_HOME/gradle.properties`.
Так они перекрывают проектные настройки, но не попадают в коммиты.

---

## Публикация на GitHub (open source)

### 1. Создать публичный репозиторий

На GitHub: **New repository** → имя (например `dpi-checker`) → **Public** → без README
(файл уже есть) → Create.

```bash
cd dpi-checker
git init -b main
git add .
git commit -m "Initial commit: DPI/DNS checker core and Flutter app"
git remote add origin git@github.com:<user>/dpi-checker.git
git push -u origin main
```

### 2. Что должно быть в репозитории

| Файл | Зачем |
|---|---|
| `README.md` | этот файл |
| `LICENSE` | MIT — без него GitHub не покажет лицензию |
| `CONTRIBUTING.md` | правила для контрибьюторов |
| `SECURITY.md` | куда сообщать об уязвимостях |
| `CODE_OF_CONDUCT.md` | правила поведения в сообществе |
| `.github/workflows/ci.yml` | тесты и сборки на каждом PR |
| `.github/workflows/release.yml` | релиз по тегу `v*` с артефактами |
| `.github/ISSUE_TEMPLATE/` | шаблоны багов и предложений |
| `.gitignore` | кэши, артефакты сборки, секреты |

> `app/pubspec.lock` **коммитится** — так сборки воспроизводимы. У библиотеки
> `packages/dpi_core/pubspec.lock` не коммитится — это её внутреннее дело.

### 3. Релизы

Тег → сборка → вложения в GitHub Release:

```bash
git tag -a v0.1.0 -m "MVP: проверка сайта, DNS и DPI"
git push origin v0.1.0
```

Workflow `release.yml` соберёт APK, AAB, macOS (DMG) и Windows (ZIP) и приложит их
к релизу с автосгенерированными release notes. Артефакты можно раздавать через
**Releases → Assets**, без Google Play.

macOS-сборка в `release.yml` подписывается и нотарифицируется, если в секретах
заданы `MACOS_CERTIFICATE`, `MACOS_SIGNING_IDENTITY` и ключ нотаризации — тогда
пользователь открывает DMG без предупреждений Gatekeeper. Без этих секретов
сборка остаётся ad-hoc: приложение запустится, но macOS попросит подтверждение
(см. «Возможные проблемы»). Android-сборка без подписи идёт с предупреждением
SmartScreen — для Google Play ключ загрузителя обязателен.

### 4. Темы, баги, вики

Issues — для багов и идей; Discussions — для вопросов «как проверить, что у меня с SNI».
Каждый баг с приложенным отчётом из приложения — отличный материал для обсуждения.

### 5. Безопасность

Не публикуйте личные данные: приложение ничего не сохраняет наружу, но отчёт может содержать
ваш IP и адреса DNS — проверяйте перед отправкой.

---

## Ограничения

- **Android**: часть проверок требует доступа к UDP/53 и TLS; часть провайдеров блокирует
  DoH-эталон — тогда часть выводов будет менее уверенной.
- **Сырые пакеты**: определение RST-инъекции на уровне пакетов требует прав администратора
  (Windows) или root (macOS/Linux) и пока не реализовано; используется эвристический анализ
  по таймингам и поведению TLS.
- **CDN и GeoDNS**: разные адреса у одного домена — норма; приложение сравнивает наборы
  адресов, а не отдельные IP.

---

## Приватность и назначение

Приложение **диагностическое**: измеряет состояние вашего канала и объясняет результат.
Это **не** инструмент обхода блокировок — обход (GoodbyeDPI, zapret, ByeDPI, VPN) — отдельная
задача. Приложение не проксирует трафик, не публикует измерения и не хранит их на серверах.

---

## Участие в проекте

- Пул-реквесты — [CONTRIBUTING.md](CONTRIBUTING.md)
- Уязвимости — [SECURITY.md](SECURITY.md)
- Поведение в сообществе — [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

Присылайте баги с **отчётом из приложения** — это самый полезный артефакт
для разбора.

---

## Лицензия

MIT — см. [LICENSE](LICENSE).

Проект открыт для контрибьюторов: см. [CONTRIBUTING.md](CONTRIBUTING.md).
