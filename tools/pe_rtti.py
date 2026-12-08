"""Найти RTTI-описание класса в PE: дескриптор типа, COL и таблицу виртуальных методов.

Запуск:
    python tools\\pe_rtti.py <файл.exe> "CECPateText" ["GetPlayerBriefInfo@GNET" ...]

Что делает:
  1. ищет ASCII-строку `.?AV<Имя>@@` (MSVC RTTI type descriptor);
  2. находит Complete Object Locator, который ссылается на дескриптор;
  3. находит таблицу виртуальных методов, чей элемент [-1] указывает на COL;
  4. печатает виртуальные адреса дескриптора, COL и vtable.

Адреса виртуальные (ImageBase + RVA). Нужен только `pefile`.
"""
from __future__ import annotations

import struct
import sys

import pefile


def sections(pe: pefile.PE):
    base = pe.OPTIONAL_HEADER.ImageBase
    out = []
    for s in pe.sections:
        out.append(
            (
                base + s.VirtualAddress,
                s.get_data(),
                base + s.VirtualAddress + s.Misc_VirtualSize,
                s.Name.decode(errors="replace").strip("\x00"),
            )
        )
    return out


def read_string(secs, va: int, limit: int = 300) -> str | None:
    for st, data, en, _ in secs:
        if st <= va < en:
            b = data[va - st : va - st + limit]
            i = b.find(b"\x00")
            if i < 0:
                i = limit
            try:
                return b[:i].decode("ascii")
            except UnicodeDecodeError:
                return None
    return None


def find_ascii(secs, needle: bytes) -> list[int]:
    hits = []
    for st, data, en, _ in secs:
        start = 0
        while True:
            i = data.find(needle, start)
            if i < 0:
                break
            hits.append(st + i)
            start = i + 1
    return hits


def find_pointers(secs, value: int) -> list[int]:
    pat = struct.pack("<Q", value)
    hits = []
    for st, data, en, _ in secs:
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                break
            # указатель должен быть выровнен по 8 байтам
            if (st + i) % 8 == 0:
                hits.append(st + i)
            start = i + 1
    return hits


def find_rvas(secs, value: int) -> list[int]:
    """x64 RTTI хранит ссылки на дескрипторы как 32-битные RVA от ImageBase."""
    pat = struct.pack("<I", value)
    hits = []
    for st, data, en, _ in secs:
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                break
            hits.append(st + i)
            start = i + 1
    return hits


def describe(secs, name: str, image_base: int) -> None:
    print(f"=== {name} ===")
    for prefix in (b".?AV", b".?AU"):
        hits = find_ascii(secs, prefix + name.encode() + b"@@")
        for name_va in hits:
            # TypeDescriptor: vfptr(8) + spare(8) + name; COL ссылается на начало.
            td = name_va - 16
            print(f"  type descriptor: {td:#x}  {read_string(secs, name_va)}")
            cols = set()
            for hit in find_rvas(secs, td - image_base):
                # COL: signature(4) offset(4) cdOffset(4) pTypeDescriptor(RVA)
                cols.add(hit - 12)
            for col in sorted(cols):
                for st, data, en, _ in secs:
                    if st <= col < en:
                        off = col - st
                        sig = struct.unpack_from("<I", data, off)[0]
                        break
                else:
                    sig = 0
                if sig not in (0, 1):
                    continue
                vt = find_vtable(secs, col)
                print(f"  COL:             {col:#x} (signature={sig})")
                if vt:
                    print(f"  vtable:          {vt:#x}")
                else:
                    print("  vtable:          не найдена")
    print()


def find_vtable(secs, col: int) -> int | None:
    """vtable[-1] указывает на COL; возвращаем адрес элемента 0."""
    hits = find_pointers(secs, col)
    # COL лежит непосредственно перед vtable; берём ближайший указатель,
    # за которым идут правдоподобные адреса кода (.text).
    for h in hits:
        vt = h + 8
        for st, data, en, nm in secs:
            if st <= vt < en:
                first = struct.unpack_from("<Q", data, vt - st)[0]
                if any(snm == ".text" and s2 <= first < e2 for s2, d2, e2, snm in secs):
                    return vt
    return None


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    pe = pefile.PE(sys.argv[1], fast_load=True)
    secs = sections(pe)
    for name in sys.argv[2:]:
        describe(secs, name, pe.OPTIONAL_HEADER.ImageBase)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
