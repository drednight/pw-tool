"""Найти в PE-файле, откуда ссылаются на строку или адрес.

Запуск:
    python tools\\pe_xref.py <файл.exe> "текст строки" 0x140AD1800 ...

Что делает:
  1. читает PE (pefile) и границы функций из .pdata;
  2. ищет каждую строку в секциях и берёт её виртуальный адрес;
  3. проходит .text дизассемблером (capstone) и находит RIP-относительные
     операнды и прямые call/jmp на нужные адреса;
  4. печатает адрес ссылки, вид ссылки и функцию, в которой она лежит.

Нужны пакеты: pip install pefile capstone
Адреса выводятся как виртуальные (ImageBase + RVA), в hex.
"""
from __future__ import annotations

import bisect
import re
import sys
from pathlib import Path

import capstone
import pefile


def load_functions(pe: pefile.PE) -> list[tuple[int, int]]:
    base = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        if s.Name.decode().strip("\x00") == ".pdata":
            raw = s.get_data()
            out = []
            for i in range(0, len(raw) - 11, 12):
                b = int.from_bytes(raw[i : i + 4], "little")
                e = int.from_bytes(raw[i + 4 : i + 8], "little")
                u = int.from_bytes(raw[i + 8 : i + 12], "little")
                if b and e and b < e and u:
                    out.append((base + b, base + e))
            out.sort()
            return out
    return []


def section_of(pe: pefile.PE, va: int):
    base = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        start = base + s.VirtualAddress
        if start <= va < start + s.Misc_VirtualSize:
            return s
    return None


def find_text(pe: pefile.PE, needle: bytes) -> int | None:
    base = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        data = s.get_data()
        i = data.find(needle)
        if i >= 0:
            return base + s.VirtualAddress + i
    return None


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    pe = pefile.PE(argv[1])
    base = pe.OPTIONAL_HEADER.ImageBase
    funcs = load_functions(pe)
    starts = [f[0] for f in funcs]

    def func_of(va: int):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and funcs[i][0] <= va < funcs[i][1]:
            return funcs[i]
        return None

    targets: dict[int, str] = {}
    for q in argv[2:]:
        if re.fullmatch(r"0x[0-9a-fA-F]+", q):
            targets[int(q, 16)] = q
        else:
            va = find_text(pe, q.encode("utf-8"))
            if va is None:
                va = find_text(pe, q.encode("utf-16-le"))
            if va is None:
                print(f"не найдено: {q!r}")
            else:
                targets[va] = repr(q)

    text = next((s for s in pe.sections if s.Name.decode().strip("\x00") == ".text"), None)
    if text is None:
        print("нет секции .text")
        return 1
    text_va = base + text.VirtualAddress
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.skipdata = True
    found = 0
    for insn in md.disasm(text.get_data(), text_va):
        hit = None
        if "rip" in insn.op_str:
            m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", insn.op_str)
            if m:
                disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                va = insn.address + insn.size + disp
                if va in targets:
                    hit = (va, "rip")
        if insn.mnemonic in ("call", "jmp") and insn.op_str.startswith("0x"):
            va = int(insn.op_str, 16)
            if va in targets:
                hit = (va, insn.mnemonic)
        if hit:
            fn = func_of(insn.address)
            where = f"функция {fn[0]:#x}..{fn[1]:#x}" if fn else "вне функции"
            print(
                f"{insn.address:#x}  {insn.mnemonic} {insn.op_str}  -> {targets[hit[0]]}"
                f"  [{hit[1]}]  {where}"
            )
            found += 1
    print(f"ссылок найдено: {found}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
