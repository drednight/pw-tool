#!/usr/bin/env bash
# ============================================================
#  PWtool — сборка (Linux / macOS).
#
#  Основная программа собирается везде, но перехват трафика
#  работает только в Windows: там живёт libpcap (Npcap).
#
#  Запуск:  ./tools/build.sh
# ============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"
DIST="$ROOT/dist"

if ! command -v cargo >/dev/null 2>&1; then
    echo "  [x] cargo не найден. Установите Rust: https://rustup.rs" >&2
    exit 1
fi

echo
echo "  PWtool — сборка"
echo "  -------------------------------------"
echo

( cd "$RUST" && cargo build --release --workspace )

mkdir -p "$DIST/tools"
cp -f "$RUST/target/release/pwtool" "$DIST/pwtool" 2>/dev/null || true
cp -f "$RUST/target/release/pwtool-setup" "$DIST/pwtool-setup" 2>/dev/null || true
cp -r "$ROOT/tools/." "$DIST/tools/"
cp -r "$ROOT/examples" "$DIST/" 2>/dev/null || true
[ -f "$ROOT/tables.ini" ] && cp -f "$ROOT/tables.ini" "$DIST/"

echo
echo "  [ok] собрано в $DIST"
echo "  Для перехвата трафика нужна Windows и установленный Npcap."
echo
