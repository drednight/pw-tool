#!/bin/sh
# Проверка типов интерфейса PWtool без графики.
#
# Полная сборка требует Windows и настоящего egui. Этот скрипт собирает
# весь код приложения (`rust/src/*.rs`, включая `gui.rs`, `datagrid.rs`
# и `theme.rs`) против заглушек egui/eframe/rfd (`tools/gui-stub`,
# `tools/rfd-stub`, `tools/probe-check/windows-sys-stub`).
#
# Сигнатуры заглушек сняты с egui 0.37 (то же проверяет
# `tools/check_egui_api.py` по исходникам egui), поэтому ловятся:
#   * ошибки типов и заимствований в интерфейсе;
#   * вызовы несуществующих методов egui;
#   * расхождения сигнатур (например `ProgressBar::show_percentage()`
#     в egui 0.37 не принимает аргумент).
#
# Использование:
#   sh tools/check-gui-types.sh
#
# Переменные окружения:
#   PWTOOL_GUI_CHECK_DIR — где собирать (по умолчанию /tmp/pwtool-gui-check).

# `set -e` здесь не нужен: ошибка Cargo разбирается ниже вручную, чтобы
# показать, где именно она случилась.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${PWTOOL_GUI_CHECK_DIR:-/tmp/pwtool-gui-check}
LOG="$WORK/build.log"

mkdir -p "$WORK/src"

# Модули приложения — те же имена, что и в main.rs, иначе `crate::…`
# в gui.rs перестанет разрешаться.
{
    echo '// Автоматически: список модулей PWtool (см. tools/check-gui-types.sh).'
    sed -n '/^mod /p' "$ROOT/rust/src/main.rs" \
        | grep -v '^mod selftest;' \
        | sed -e 's|^mod \([a-z_]*\);|#[path = "'"$ROOT"'/rust/src/\1.rs"]\npub mod \1;|'
    echo '#[cfg(test)]'
    echo '#[path = "'"$ROOT"'/rust/src/selftest.rs"]'
    echo 'pub mod selftest;'
    echo 'pub use pwcap;'
} > "$WORK/src/lib.rs"

sed -e "s#PWTOOL_RUST#$ROOT/rust#g" \
    -e "s#PWTOOL_TOOLS#$ROOT/tools#g" \
    "$ROOT/tools/gui-stub/Cargo.toml.in" > "$WORK/Cargo.toml"

cd "$WORK"

# Если в sysroot нет rust-lld, линкер нужно переключить на системный.
SYSROOT=$(rustc --print sysroot 2>/dev/null || echo "")
if [ -n "$SYSROOT" ] && [ ! -e "$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" ]; then
    if ! command -v ld.lld >/dev/null 2>&1; then
        WRAP=${TMPDIR:-/tmp}/ldwrap
        mkdir -p "$WRAP"
        printf '#!/bin/sh\nexec /usr/bin/ld "$@"\n' > "$WRAP/ld.lld"
        chmod +x "$WRAP/ld.lld"
        PATH="$WRAP:$PATH"
        export PATH
    fi
    RUSTFLAGS="${RUSTFLAGS:-} -Clink-self-contained=no -Clinker-features=-lld"
    export RUSTFLAGS
fi

cargo build --offline --message-format short "$@" > "$LOG" 2>&1
STATUS=$?

# Сначала — диагностика по коду PWtool: у заглушек свои сообщения, они
# в конце вывода и мешают разобраться.
OWN=$(grep -F "$ROOT/rust/src/" "$LOG" || true)
if [ -n "$OWN" ]; then
    echo "$OWN"
fi

# Ошибка Cargo — это ошибка проверки, даже если она случилась не в
# `rust/src`: сломанная заглушка или несовместимый крейт тоже делают
# проверку бесполезной. Раньше такой случай молча считался успехом.
if [ "$STATUS" -ne 0 ]; then
    if ! echo "$OWN" | grep -q ": error"; then
        echo "--- прочие сообщения сборки ---"
        tail -n 40 "$LOG"
    fi
    echo "проверка типов интерфейса: ОШИБКИ"
    exit 1
fi

echo "проверка типов интерфейса: ошибок нет"
