"""Извлечь чат-смайлы Perfect World из surfaces.pck в assets/smileys.

Запуск: python tools/make_smileys.py [путь-к-surfaces.pck]

Что делает:
  1. читает каталог PCK (свой ридер, см. tools/pck.py);
  2. достаёт Surfaces/InGame/Emotions<N>.txt и .dds (N = 0..31);
  3. .dds в файлах игры уже DDS; если попадётся сырой 8-битный тайл-атлас,
     собирает из него DDS с палитрой;
  4. использует начальный кадр и число кадров из каждой строки .txt;
  5. сохраняет превью assets/smileys/<set>_<index>.webp, полный набор
     исходных кадров — в assets/smileys/frames/set_<set>.png, и общий атлас
     превью assets/smileys/atlas.webp и atlas.png (для отладки);
  6. печатает сводку для проверки.

Зависимости: Pillow (с поддержкой WebP). Rust-приложение WebP не читает —
иконки грузятся own RGBA-загрузчиком (см. rust/src/smileys.rs).
"""
from __future__ import annotations

import re
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "smileys"
DEFAULT_PCK = Path(r"Y:\PW\Perfect World\element\surfaces.pck")
TILE = 32
ATLAS_COLS = 16

# Каталог PCK: (尾) ревизии -> смещения полей записи.
REVISIONS = {
    0x20003: (280, 288, 264, 8, 272, 276, 272, 16),
    0x20002: (272, 276, 260, 4, 264, 268, 268, 12),
    0x20001: (272, 276, 260, 4, 264, 268, 268, 12),
}


def u32(buf, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _record_ending_at(buf, end: int, reclen: int, span: int = 1 << 20):
    """Найти начало записи, кончающейся в `end` (запись zlib-сжата)."""
    low = max(0, end - span)
    for start in range(end - 2, low - 1, -1):
        if buf[start] != 0x78:
            continue
        raw = buf[start:end]
        if len(raw) < 2 or ((raw[0] << 8) | raw[1]) % 31 != 0:
            continue
        try:
            out = zlib.decompressobj().decompress(raw)
        except zlib.error:
            continue
        if len(out) == reclen:
            return out, start
    return None, end


def read_directory(buf):
    """Список записей (имя, смещение, размер, сжатый размер)."""
    size = len(buf)
    version = u32(buf, size - 4)
    header, entry, offset_at, _ow, size_at, comp_at, guard1, _flags = REVISIONS[version]
    trailer = size - (header + 8)
    count = u32(buf, trailer + header)
    end = trailer
    out = []
    for i in range(count):
        rec, start = _record_ending_at(buf, end, entry)
        if rec is None:
            raise ValueError(f"нет записи, кончающейся в {end} (запись {i})")
        zero = rec[:260].find(b"\0")
        name = rec[: zero if zero >= 0 else 260].decode("gbk", "replace")
        out.append(
            (
                name.replace("\\", "/").lower(),
                struct.unpack_from("<Q", rec, offset_at)[0],
                u32(rec, size_at),
                u32(rec, comp_at),
            )
        )
        end = start - 8
    out.reverse()
    return out


def read_entry(buf, entry) -> bytes:
    _name, off, usize, clen = entry
    blob = buf[off : off + clen]
    return zlib.decompress(blob) if clen < usize else blob


def raw_to_dds(blob: bytes) -> bytes:
    """Сырой атлас 8-битных индексов -> DDS с палитрой (серой)."""
    if len(blob) % TILE * TILE:
        raise ValueError(f"сырой размер {len(blob)} не кратен 1024")
    tiles = len(blob) // (TILE * TILE)
    rows = (tiles + ATLAS_COLS - 1) // ATLAS_COLS
    width, height = ATLAS_COLS * TILE, rows * TILE
    pal = bytearray()
    for i in range(256):
        pal += bytes([i, i, i, 255])
    hdr = bytearray(128)
    hdr[0:4] = b"DDS "
    struct.pack_into("<I", hdr, 4, 124)
    struct.pack_into("<I", hdr, 8, 0x00081007)
    struct.pack_into("<I", hdr, 12, height)
    struct.pack_into("<I", hdr, 16, width)
    struct.pack_into("<I", hdr, 20, width)
    struct.pack_into("<I", hdr, 76, 32)
    struct.pack_into("<I", hdr, 80, 0x100)  # DDPF_PALETTEINDEXED8
    struct.pack_into("<I", hdr, 108, 0x1000)
    data = bytearray(hdr) + pal
    for ty in range(rows):
        for tx in range(ATLAS_COLS):
            idx = ty * ATLAS_COLS + tx
            tile = blob[idx * 1024 : (idx + 1) * 1024] if idx < tiles else bytes(1024)
            y0 = height - (ty + 1) * TILE
            for row in range(TILE):
                dst = (y0 + row) * width + tx * TILE
                data[dst : dst + TILE] = tile[row * TILE : (row + 1) * TILE]
    return bytes(data)


def main(argv: list[str]) -> int:
    from PIL import Image  # отложенный импорт: понятная ошибка вместо traceback

    pck = Path(argv[1]) if len(argv) > 1 else DEFAULT_PCK
    if not pck.exists():
        print(f"не найден {pck}")
        return 2

    with pck.open("rb") as f:
        buf = f.read()
    entries = {e[0]: e for e in read_directory(buf)}

    OUT.mkdir(parents=True, exist_ok=True)
    frame_dir = OUT / "frames"
    frame_dir.mkdir(parents=True, exist_ok=True)
    pat = re.compile(r'(\d+)\s+(\d+)\s+"([^"]*)"')
    tiles: list[tuple[int, int, str, Path]] = []
    frame_total = 0
    for n in range(32):
        key_txt = f"surfaces/ingame/emotions{n}.txt"
        key_dds = f"surfaces/ingame/emotions{n}.dds"
        if key_txt not in entries or key_dds not in entries:
            continue
        items = pat.findall(read_entry(buf, entries[key_txt]).decode("utf-16", "replace"))
        blob = read_entry(buf, entries[key_dds])
        if blob[:4] != b"DDS ":
            blob = raw_to_dds(blob)
        tmp = OUT / f"_sheet_{n}.dds"
        tmp.write_bytes(blob)
        sheet = Image.open(tmp).convert("RGBA")
        tmp.unlink()
        cols = sheet.width // TILE
        available = cols * (sheet.height // TILE)
        # Сохраняем полный исходный atlas кадров отдельно. Значения `frame`
        # и `frames` в chat_smileys.csv адресуют именно эту раскладку.
        sheet.save(frame_dir / f"set_{n}.png", "PNG")
        for idx, (start_text, count_text, name) in enumerate(items):
            start, count = int(start_text), int(count_text)
            if count <= 0 or start < 0 or start + count > available:
                print(
                    f"  набор {n}, смайл {idx}: кадры {start}..{start + count} "
                    f"вне атласа ({available} кадров)"
                )
                continue
            tx, ty = start % cols, start // cols
            tile = sheet.crop((tx * TILE, ty * TILE, tx * TILE + TILE, ty * TILE + TILE))
            out = OUT / f"{n}_{idx}.webp"
            tile.save(out, "WEBP", lossless=True, quality=100, method=6)
            tiles.append((n, idx, name, out))
            frame_total += count

    tiles.sort(key=lambda r: (r[0], r[1]))
    rows = (len(tiles) + ATLAS_COLS - 1) // ATLAS_COLS
    atlas = Image.new("RGBA", (ATLAS_COLS * TILE, rows * TILE), (0, 0, 0, 0))
    for i, (_n, _idx, _name, p) in enumerate(tiles):
        atlas.paste(Image.open(p).convert("RGBA"), ((i % ATLAS_COLS) * TILE, (i // ATLAS_COLS) * TILE))
    atlas.save(OUT / "atlas.webp", "WEBP", lossless=True, quality=100, method=6)
    atlas.save(OUT / "atlas.png")

    total = sum(p.stat().st_size for *_, p in tiles)
    print(f"наборов: {len({t[0] for t in tiles})}, смайлов: {len(tiles)}, кадров: {frame_total}")
    print(f"кадры по наборам: {frame_dir}")
    print(f"каталог: {OUT}")
    print(f"webp: {total} байт, атлас {atlas.width}x{atlas.height}: {(OUT / 'atlas.webp').stat().st_size} байт")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))