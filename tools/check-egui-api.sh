#!/bin/sh
# Проверка вызовов egui против настоящих исходников egui 0.37.
#
# Скрипт `tools/check_egui_api.py` сверяет каждое обращение к egui в
# `rust/src` (имя метода и число аргументов) с исходниками egui 0.37.
# Исходники нужны рядом с проектом; если их нет, они скачиваются.
#
# Использование:
#   sh tools/check-egui-api.sh
#
# Переменные окружения:
#   EGUI_SRC — папка с исходниками egui (по умолчанию /tmp/egui-src);
#              в ней должна быть подпапка `crates`.

set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
EGUI_SRC=${EGUI_SRC:-/tmp/egui-src}
EGUI_VERSION=0.37.0

if [ ! -d "$EGUI_SRC/crates/egui" ]; then
    echo "исходники egui $EGUI_VERSION скачиваются в $EGUI_SRC"
    TMP=$(mktemp -d)
    curl -fsSL "https://codeload.github.com/emilk/egui/tar.gz/refs/tags/$EGUI_VERSION" \
        -o "$TMP/egui.tar.gz"
    mkdir -p "$EGUI_SRC"
    tar -xzf "$TMP/egui.tar.gz" -C "$EGUI_SRC" --strip-components=1
    rm -rf "$TMP"
fi

python3 "$ROOT/tools/check_egui_api.py" "$EGUI_SRC/crates" "$ROOT/rust/src"
