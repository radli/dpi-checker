#!/usr/bin/env bash
#
# Подпись, нотаризация и упаковка macOS-сборки DPI Checker.
#
# Порядок работ (как требует Apple):
#   1. подписать приложение изнутри наружу (фреймворки → сам .app);
#   2. отправить подписанное приложение в notarytool и прибить тикет
#      (stapler) — иначе офлайн-пользователь не запустит приложение;
#   3. собрать DMG (внутри — .app и симлинк на /Applications);
#   4. подписать сам DMG, отправить в notarytool и прибить тикет.
#
# Без сертификата Developer ID шаги нотаризации пропускаются: сборка
# остаётся ad-hoc, и macOS при первом запуске спросит подтверждение.
#
# Переменные окружения:
#   MACOS_SIGNING_IDENTITY  — имя identity, например
#       "Developer ID Application: Имя (TEAMID)"; если не задано — ad-hoc.
#   MACOS_NOTARY_PROFILE     — профиль notarytool в связке ключей
#       (для локального запуска: xcrun notarytool store-credentials).
#   MACOS_P8_PATH            — путь к AuthKey_XXXX.p8 (ключ App Store Connect).
#   MACOS_KEY_ID             — Key ID для этого ключа.
#   MACOS_ISSUER_ID          — Issuer ID для этого ключа.
#
# Скрипт можно звать и локально, и из CI: все пути считаются от корня
# репозитория.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$REPO_ROOT/app"
PRODUCTS_DIR="$APP_DIR/build/macos/Build/Products/Release"
ENTITLEMENTS="$APP_DIR/macos/Runner/Release.entitlements"
RELEASE_DIR="$APP_DIR/release"
USER_README="$REPO_ROOT/docs/README.md"

VOLUME_NAME="DPI Checker"
DMG_NAME="dpi-checker-macos.dmg"

IDENTITY="${MACOS_SIGNING_IDENTITY:-}"
NOTARY_PROFILE="${MACOS_NOTARY_PROFILE:-}"
P8_PATH="${MACOS_P8_PATH:-}"
KEY_ID="${MACOS_KEY_ID:-}"
ISSUER_ID="${MACOS_ISSUER_ID:-}"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mВНИМАНИЕ:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mОШИБКА:\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Поиск собранного приложения
# ---------------------------------------------------------------------------

find_app() {
  [ -d "$PRODUCTS_DIR" ] ||
    die "Нет каталога сборки $PRODUCTS_DIR — сначала соберите: flutter build macos --release"
  local app
  app="$(find "$PRODUCTS_DIR" -maxdepth 1 -name '*.app' -print -quit)"
  [ -n "$app" ] || die "В $PRODUCTS_DIR нет ни одного .app"
  printf '%s\n' "$app"
}

# ---------------------------------------------------------------------------
# Подпись
# ---------------------------------------------------------------------------

# codesign иногда падает на «занятой» связке ключей — повторяем попытки.
codesign_retry() {
  local attempt=1
  while :; do
    if codesign "$@"; then
      return 0
    fi
    [ "$attempt" -ge 3 ] && return 1
    warn "codesign не сработал (попытка $attempt), повторяем"
    attempt=$((attempt + 1))
    sleep 3
  done
}

sign_bundle() {
  local app="$1"
  local identity="$2"

  if [ -n "$identity" ]; then
    # Developer ID: hardened runtime обязателен для нотаризации, плюс
    # защитная метка времени — её тоже требует notary service.
    local flags=(--force --options runtime --timestamp)
  else
    # ad-hoc: без метки времени и hardened runtime notarization не пройдёт,
    # но такое приложение хотя бы запускается после подтверждения.
    local flags=(--force)
    # Для ad-hoc codesign требует одиночный дефис вместо имени identity.
    identity="-"
  fi

  log "Подписываем фреймворки и вложения (сначала самые глубокие)"
  # -depth: сначала листовые библиотеки, потом содержащие их фреймворки,
  # иначе подпись контейнера затрёт подпись того, что внутри.
  while IFS= read -r -d '' item; do
    codesign_retry "${flags[@]}" --sign "$identity" "$item"
  done < <(find "$app/Contents" -depth \
    \( -name '*.dylib' -o -name '*.framework' -o -name '*.bundle' \
       -o -name '*.xpc' -o -name '*.appex' \) -print0)

  log "Подписываем приложение: $app"
  codesign_retry "${flags[@]}" \
    --entitlements "$ENTITLEMENTS" \
    --sign "$identity" "$app"

  log "Проверяем подпись"
  codesign --verify --deep --strict --verbose=2 "$app"
}

# ---------------------------------------------------------------------------
# Нотаризация
# ---------------------------------------------------------------------------

# notifier_submits <путь к файлу> — отправляет файл в notary service и
# дожидается результата. Возвращает 1, если нотаризация недоступна.
notifier_submit() {
  local file="$1"

  if [ -n "$NOTARY_PROFILE" ]; then
    log "Отправляем в notary service ($NOTARY_PROFILE): $(basename "$file")"
    xcrun notarytool submit "$file" --keychain-profile "$NOTARY_PROFILE" --wait
    return 0
  fi

  if [ -n "$P8_PATH" ] && [ -n "$KEY_ID" ] && [ -n "$ISSUER_ID" ]; then
    log "Отправляем в notary service (ключ App Store Connect): $(basename "$file")"
    xcrun notarytool submit "$file" \
      --key "$P8_PATH" --key-id "$KEY_ID" --issuer "$ISSUER_ID" --wait
    return 0
  fi

  return 1
}

# ---------------------------------------------------------------------------
# Основной сценарий
# ---------------------------------------------------------------------------

main() {
  local app
  app="$(find_app)"
  log "Приложение: $app"

  mkdir -p "$RELEASE_DIR"

  # --- подпись ------------------------------------------------------------
  sign_bundle "$app" "$IDENTITY"

  if [ -z "$IDENTITY" ]; then
    warn "MACOS_SIGNING_IDENTITY не задан — сборка ad-hoc, без Developer ID."
    warn "macOS спросит подтверждение при первом запуске (Системные настройки →"
    warn "Конфиденциальность и безопасность → «Открыть всё равно»)."
  fi

  # --- нотаризация приложения -------------------------------------------
  local zip_path="$RELEASE_DIR/.notarize-app.zip"
  local notarized=0
  if [ -n "$IDENTITY" ]; then
    log "Готовим архив для нотаризации"
    rm -f "$zip_path"
    ditto -c -k --keepParent "$app" "$zip_path"
    if notifier_submit "$zip_path"; then
      log "Прибиваем тикет нотаризации к приложению"
      xcrun stapler staple "$app"
      xcrun stapler validate "$app"
      notarized=1
    else
      warn "Нотаризация не выполнена (нет credentials) — продолжаю без неё"
    fi
    rm -f "$zip_path"
  fi

  log "Итоговая проверка подписи"
  codesign --verify --deep --strict --verbose=2 "$app"
  codesign -dv --verbose=2 "$app" 2>&1 | sed 's/^/    /'

  # --- сборка DMG ---------------------------------------------------------
  # staging — внутри build/: оттуда его уберёт flutter clean, и скрипт
  # не зависит от доступности /tmp.
  local staging
  mkdir -p "$APP_DIR/build"
  staging="$(mktemp -d "$APP_DIR/build/dmg-staging.XXXXXX")"
  # Значение подставляется сразу (двойные кавычки): к моменту срабатывания
  # EXIT локальная переменная уже не в области видимости, и при set -u
  # trap упал бы с «unbound variable», оставив каталог и сорвав код выхода.
  trap "rm -rf '$staging'" EXIT

  cp -R "$app" "$staging/"
  ln -s /Applications "$staging/Applications"

  # Короткая инструкция для пользователя: что делать с карантином. Без неё
  # первый запуск упирается в диалог Gatekeeper, и люди не знают, что делать.
  if [ -f "$USER_README" ]; then
    cp "$USER_README" "$staging/README.md"
  else
    warn "Не найден $USER_README — образ уйдёт без инструкции"
  fi

  log "Собираем DMG"
  rm -f "$RELEASE_DIR/$DMG_NAME"
  log "Содержимое образа:"
  ls -1 "$staging" | sed 's/^/    /'
  # hdiutil create -srcfolder помечен устаревшим в свежих macOS (просят
  # diskutil image create), но на образе macos-15 в CI работает штатно.
  hdiutil create -volname "$VOLUME_NAME" -srcfolder "$staging" \
    -format UDZO -ov "$RELEASE_DIR/$DMG_NAME"

  # --- подпись и нотаризация DMG -----------------------------------------
  if [ -n "$IDENTITY" ]; then
    log "Подписываем DMG"
    codesign_retry --force --timestamp --sign "$IDENTITY" "$RELEASE_DIR/$DMG_NAME"

    if [ "$notarized" -eq 1 ] && notifier_submit "$RELEASE_DIR/$DMG_NAME"; then
      log "Прибиваем тикет нотаризации к DMG"
      xcrun stapler staple "$RELEASE_DIR/$DMG_NAME"
      xcrun stapler validate "$RELEASE_DIR/$DMG_NAME"
    fi
  fi

  log "Готово: $RELEASE_DIR/$DMG_NAME"
  if [ -z "$IDENTITY" ]; then
    warn "Приложение ad-hoc: перед первым запуском снимите карантин:"
    warn "  xattr -dr com.apple.quarantine \"/Applications/<имя>.app\""
  fi
}

main "$@"
