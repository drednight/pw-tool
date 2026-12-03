#!/bin/sh
# Рабочие инструменты над готовой записью: чат и пересчёт покрытия.
#
# Полная сборка PWtool требует crates.io (egui, rfd, ctrlc), а эти операции —
# только модули без графики. Поэтому используется тот же офлайн-проект, что и
# в tools/check-offline.sh, но с добавленным бинарником rec_tools.
#
# Использование:
#   sh tools/rec-tools.sh chat     <папка_записи> [out.csv]
#   sh tools/rec-tools.sh coverage <папка_записи>
#   sh tools/rec-tools.sh dump     <папка_записи>

set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${PWTOOL_OFFLINE_DIR:-/tmp/pwtool-offline}

if [ $# -lt 2 ]; then
    echo "использование: sh tools/rec-tools.sh chat|coverage|dump <папка_записи> [out.csv]" >&2
    exit 1
fi

mkdir -p "$WORK/src/bin"

# Список модулей без egui: их можно собрать на любой платформе.
MODULES="crypto net time keys mppc gnet csv fmt characters sqlite base monsters \
skill_names timeline damage dictfit dump inspect gridlogic tables db integrity recover \
sessions actions workspace batch compare events export selftest chat chatwire chatextract setup reports \
sidebyside tick objtab fixed"

{
    echo '// Автоматически: список модулей без egui (см. tools/check-offline.sh).'
    echo '#[allow(dead_code)]'
    for m in $MODULES; do
        [ "$m" = "selftest" ] && echo "#[cfg(test)]"
        echo "#[path = \"$ROOT/rust/src/$m.rs\"]"
        echo "pub mod $m;"
    done
    echo 'pub use pwcap;'
} > "$WORK/src/lib.rs"

cat > "$WORK/Cargo.toml" <<EOF
[package]
name = "pwtool-offline"
version = "0.1.0"
edition = "2021"

[dependencies]
pw-capture = { path = "$ROOT/rust/pwcap" }

[[bin]]
name = "rec_tools"
path = "src/bin/rec_tools.rs"
EOF

cp "$ROOT/tools/rec-tools/main.rs" "$WORK/src/bin/rec_tools.rs"

# Линкер: тот же обходной путь, что и в check-offline.sh.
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

# Пути делаем абсолютными ДО смены папки: сборка идёт в отдельной папке.
CMD=$1
shift
ARGS=""
for a in "$@"; do
    case "$a" in
        /*) A=$a ;;
        *)  A=$(cd "$(dirname "$a")" && pwd)/$(basename "$a") ;;
    esac
    ARGS="$ARGS $A"
done

cd "$WORK"
cargo build --offline --bin rec_tools >&2

exec "$WORK/target/debug/rec_tools" "$CMD" $ARGS
