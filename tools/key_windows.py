#!/usr/bin/env python3
"""Ключ может буквально лежать в открытых участках записи.

Перебираем все окна (и все длины 8..48) в НЕЗАШИФРОВАННЫХ участках:
  * тела 0x451 (46 байт) — 16 штук;
  * приветствия сервера type1/size60 — 16 штук;
  * открытый `02 12 10 <16>` классического сервера;
  * эталонные открытые участки (ident/resp, приветствие).

Проверяем и как «сырой» RC4-ключ, и как MD5/HMAC-производные.
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
REF = "/home/user/pw-tool/examples/session/capture_1795785005.pcap"

ORACLE = {
    0: 0xAD, 1: 0xCE, 2: 0xF3, 3: 0x63, 4: 0xEB, 5: 0x9A,
    12: 0x5B, 13: 0x58, 14: 0xAE, 15: 0x76,
    44: 0x19, 45: 0xC5, 46: 0xE0, 47: 0x25,
    48: 0x69, 49: 0x3E, 50: 0x95, 51: 0xC0,
}
MAXP = 52
IDENT = b"153909633"


def rc4_ks(key, n):
    s = list(range(256))
    j = 0
    kl = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % kl]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(s[si + sj & 0xFF])
    return bytes(out)


def check(key):
    k = rc4_ks(key, MAXP)
    return all(k[p] == v for p, v in ORACLE.items())


def open_regions(path):
    segs, _ = collect(path)
    regs = []
    for k, ss in segs.items():
        buf = reassemble(ss)[1]
        if k[1] == 29000 and k[3] != 29000 and len(buf) > 49 and buf[:3] == b"\x84\x51":
            regs.append(("0x451 тело %s:%d" % (k[0], k[3]), buf[3:49]))
        if k[1] == 29000 and k[3] != 29000 and len(buf) > 62 and buf[:2] == b"\x01\x3c":
            regs.append(("hello %s:%d" % (k[0], k[3]), buf[2:62]))
        if k[1] == 29000 and k[3] != 29000 and len(buf) > 20 and buf[:3] == b"\x02\x12\x10":
            regs.append(("02 12 10 %s:%d" % (k[0], k[3]), buf[:20]))
        if k[1] != 29000 and k[3] == 29000 and len(buf) > 13 and buf[0] == 0x03:
            regs.append(("логин %s:%d" % (k[0], k[3]), buf[:70]))
    return regs


def main():
    regs = open_regions(P) + open_regions(REF)
    print("открытых участков: %d" % len(regs))
    seen = set()
    n = 0
    for name, data in regs:
        L = len(data)
        for ln in range(4, min(L, 64) + 1):
            for i in range(L - ln + 1):
                w = data[i:i + ln]
                if w in seen:
                    continue
                seen.add(w)
                n += 1
                if check(w):
                    print("*** СОВПАЛО (raw): %s окно[%d:%d] %s" % (name, i, i + ln, w.hex()))
                if check(hashlib.md5(w).digest()):
                    print("*** СОВПАЛО (md5): %s окно[%d:%d] %s" % (name, i, i + ln, w.hex()))
                if check(hmac.new(IDENT, w, hashlib.md5).digest()):
                    print("*** СОВПАЛО (hmac ident): %s окно[%d:%d] %s" % (name, i, i + ln, w.hex()))
                if check(hashlib.md5(w + IDENT).digest()):
                    print("*** СОВПАЛО (md5 w+ident): %s окно[%d:%d] %s" % (name, i, i + ln, w.hex()))
    print("проверено окон: %d" % n)


if __name__ == "__main__":
    main()
