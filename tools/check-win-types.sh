#!/bin/sh
# Проверка Windows-только кода PWtool без Windows.
#
# Код с `#[cfg(windows)]` (трей, одиночный экземпляр, консоль, короткие
# пути, путь к exe клиента) на Linux не собирается вообще. Здесь он
# собирается против заглушки `windows-sys` 0.61 — сигнатуры те же, что в
# настоящих привязках windows-rs.
#
# Использование:
#   sh tools/check-win-types.sh
#
# Переменные окружения:
#   PWTOOL_WIN_CHECK_DIR — где собирать (по умолчанию /tmp/pwtool-win-check).

# `set -e` здесь не нужен: ошибка Cargo разбирается ниже вручную.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${PWTOOL_WIN_CHECK_DIR:-/tmp/pwtool-win-check}

# Вырезать Windows-куски из rust/src — как есть, без правок.
python3 "$ROOT/tools/win-check/extract.py"

mkdir -p "$WORK/src"
cp "$ROOT/tools/win-check/Cargo.toml" "$WORK/Cargo.toml"
cp "$ROOT/tools/win-check/src/lib.rs" "$WORK/src/lib.rs"
rm -rf "$WORK/generated"
cp -r "$ROOT/tools/win-check/generated" "$WORK/generated"

# Пути в Cargo.toml — на заглушки в этом же проекте.
sed -i "s#path = \"../gui-stub\"#path = \"$ROOT/tools/gui-stub\"#" "$WORK/Cargo.toml"
sed -i "s#path = \"../probe-check/windows-sys-stub\"#path = \"$ROOT/tools/probe-check/windows-sys-stub\"#" "$WORK/Cargo.toml"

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
fi

# `--cfg windows` включает ветку Windows. `windows` — встроенный флаг
# компилятора, поэтому его включение приходится разрешать явно.
RUSTFLAGS="--cfg windows -Aexplicit_builtin_cfgs_in_flags -Clink-self-contained=no -Clinker-features=-lld"
export RUSTFLAGS

LOG="$WORK/build.log"
cargo check --offline --message-format short > "$LOG" 2>&1
STATUS=$?

# Пути в логе: свой код — абсолютный, вырезанные куски — относительные
# (`src/../generated/…`), поэтому ищутся по обоим признакам.
OWN=$(grep -E "$ROOT/rust/src/|generated/" "$LOG" || true)
if [ -n "$OWN" ]; then
    echo "$OWN"
fi

# Ошибка Cargo — ошибка проверки, даже если она не в нашем коде: сломанная
# заглушка тоже делает проверку бесполезной.
if [ "$STATUS" -ne 0 ]; then
    if ! echo "$OWN" | grep -q ": error"; then
        echo "--- прочие сообщения сборки ---"
        tail -n 40 "$LOG"
    fi
    echo "проверка Windows-кода: ОШИБКИ"
    exit 1
fi

echo "проверка Windows-кода: ошибок нет"
