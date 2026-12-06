#!/usr/bin/env python3
"""Extract per-frame timing markers from readable client Emotions*.txt files.

The timing values are kept as relative source markers: their unit is unknown.
Binary/obfuscated files are skipped rather than decoded speculatively.
"""
from __future__ import annotations

import csv
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "assets" / "smileys" / "База Смайликов"
OUTPUT = ROOT / "rust" / "src" / "data" / "chat_smiley_timings.csv"
ROW = re.compile(r'^\s*(\d+)\s+(\d+)\s+"(.*?)"\s*(.*?)\s*$')


def decode_text(set_id: int, path: Path) -> tuple[str, str] | None:
    supplied = SOURCE / f"emotions{set_id}.decoded.txt"
    if supplied.is_file():
        return supplied.read_text(encoding="utf-8"), f"user:{supplied.name}"
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16"), path.name
    # Some client dumps are binary/packed. Do not guess a text encoding.
    return None


def main() -> None:
    out: list[list[str]] = []
    skipped: list[int] = []
    supplied_sets: list[int] = []
    for set_id in range(12):
        path = SOURCE / f"emotions{set_id}.txt"
        decoded = decode_text(set_id, path)
        if decoded is None:
            skipped.append(set_id)
            continue
        text, source = decoded
        if source.startswith("user:"):
            supplied_sets.append(set_id)
        rows = 0
        expected_frame = 0
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match = ROW.match(line)
            if not match:
                raise SystemExit(f"неразобранная строка в {source}: {line[:100]!r}")
            frame, count, name, rest = match.groups()
            times = re.findall(r"\d+", rest)
            frame_start = int(frame)
            expected = int(count)
            parsed = [int(value) for value in times]
            if len(parsed) != expected or any(a >= b for a, b in zip(parsed, parsed[1:])):
                raise SystemExit(f"неожиданные тайминги в {source}: {line[:100]!r}")
            if frame_start != expected_frame:
                raise SystemExit(
                    f"пропуск/перекрытие кадров в наборе {set_id}: "
                    f"ждали {expected_frame}, получили {frame_start}"
                )
            out.append([str(set_id), str(rows), frame, count, name, ",".join(times), source])
            expected_frame += expected
            rows += 1
        if rows == 0:
            raise SystemExit(f"в {source} не найдено записей")
        dds = SOURCE / f"emotions{set_id}.dds"
        data = dds.read_bytes()
        if len(data) < 128 or data[:4] != b"DDS ":
            raise SystemExit(f"нет корректного DDS-заголовка: {dds}")
        height, width = struct.unpack_from("<II", data, 12)
        capacity = (width // 32) * (height // 32)
        if expected_frame > capacity:
            raise SystemExit(
                f"набор {set_id}: до кадра {expected_frame}, DDS вмещает только {capacity}"
            )
    # Не подмешивать тайминг к соседней записи: сверяем каждый начальный
    # кадр и число кадров с каталогом, который использует приложение.
    catalog = ROOT / "rust" / "src" / "data" / "chat_smileys.csv"
    expected: dict[tuple[int, int], tuple[str, str, str]] = {}
    with catalog.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file, delimiter=";"):
            expected[(int(row["set"]), int(row["index"]))] = (
                row["name"], row["frame"], row["frames"]
            )
    for row in out:
        key = (int(row[0]), int(row[1]))
        if expected.get(key) != (row[4], row[2], row[3]):
            raise SystemExit(
                f"имя/кадры {row[4]!r} {row[2]}×{row[3]} "
                f"не совпадают с каталогом смайлов для {key}"
            )
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, delimiter=";", lineterminator="\n")
        writer.writerow(["set", "index", "frame", "frames", "name", "markers", "source"])
        writer.writerows(out)
    print(f"извлечено {len(out)} последовательностей из текстовых наборов")
    print(f"текст от пользователя использован для наборов: {', '.join(map(str, supplied_sets)) or 'нет'}")
    print(f"необработанные бинарные наборы без расшифровки: {', '.join(map(str, skipped)) or 'нет'}")
    print("исходные emotions*.txt оставлены без изменений")
    print(f"вывод: {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
