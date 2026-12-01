#!/usr/bin/env bash
#
# Проверка workflow-файлов GitHub Actions.
#
# Зачем: GitHub не показывает ошибки в workflow как «упавшую джобу» —
# он отказывается запускать файл целиком, если в нём есть невалидное
# выражение. Прогон падает мгновенно, с нулём джоб, и понять причину
# можно только через страницу прогона. Типичный случай — контекст
# `secrets` в условии шага (`if: ${{ secrets.X != '' }}`): он доступен
# в run/env/with, но не в if, и из-за этого перестаёт работать весь
# релизный workflow.
#
# actionlint повторяет правила GitHub по выражениям и контекстам, а
# заодно проверяет shell-скрипты в шагах.
#
# Скрипт скачивает actionlint во временный каталог и прогоняет его по
# всем файлам в .github/workflows. Работает и локально, и в CI.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="1.7.12"

# Контрольные суммы официальных сборок actionlint (release v${VERSION}).
sha_linux_amd64="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"
sha_linux_arm64="325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6"
sha_darwin_amd64="5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644"
sha_darwin_arm64="aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mОШИБКА:\033[0m %s\n' "$*" >&2; exit 1; }

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
  x86_64)
    arch=amd64
    sha="$sha_linux_amd64"
    ;;
  aarch64 | arm64)
    arch=arm64
    sha="$sha_linux_arm64"
    ;;
  *)
    die "Неизвестная архитектура: $(uname -m)"
    ;;
esac

case "$os" in
  darwin)
    case "$arch" in
      amd64) sha="$sha_darwin_amd64" ;;
      arm64) sha="$sha_darwin_arm64" ;;
    esac
    ;;
  linux) ;;
  *) die "Неизвестная ОС: $os" ;;
esac

work="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/actionlint-${VERSION}"
mkdir -p "$work"
tarball="$work/actionlint.tgz"

log "Скачиваем actionlint v${VERSION} (${os}/${arch})"
curl -sSfL -o "$tarball" \
  "https://github.com/rhysd/actionlint/releases/download/v${VERSION}/actionlint_${VERSION}_${os}_${arch}.tar.gz"

log "Проверяем контрольную сумму"
if command -v sha256sum > /dev/null 2>&1; then
  echo "${sha}  ${tarball}" | sha256sum -c - > /dev/null
else
  echo "${sha}  ${tarball}" | shasum -a 256 -c - > /dev/null
fi

tar -xzf "$tarball" -C "$work" actionlint

log "Проверяем workflow-файлы"
cd "$REPO_ROOT"
"$work/actionlint" .github/workflows/*.yml
log "Ошибок нет"
