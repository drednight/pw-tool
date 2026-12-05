#!/usr/bin/env python3
"""Проверка: как перекрытия TCP влияют на расшифровку эталонной сессии.

Вариант A — перекрытия отбрасываются (правильная склейка TCP).
Вариант B — перекрытия сохраняются (так работала исходная утилита,
          породившая файлы examples/session/*.bin).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect  # noqa: E402
from mppc_ref import decode  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

CAP = "examples/session/capture_1795785005.pcap"
KEY_C = bytes.fromhex("b23cf8bfb3929930a81b4d87ed36418c")
KEY_S = bytes.fromhex("d89b0349436a60096639f9f8d38242c8")


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(b ^ s[si + sj & 0xFF])
    return bytes(out)


def build(segments, keep_overlap):
    data = sorted([s for s in segments if s[2]], key=lambda s: s[0])
    base = data[0][0]
    buf = bytearray()
    end = 0
    dup = 0
    for seq, flags, payload, ts in data:
        s = seq - base
        if s > len(buf):
            buf.extend(b"\x00" * (s - len(buf)))
        skip = 0 if keep_overlap else max(0, len(buf) - s)
        if skip < len(payload):
            dup += skip
            buf.extend(payload[skip:])
        end = max(end, s + len(payload))
    return bytes(buf), dup


def chain(buf):
    p = 0
    n = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        e = q2 + size
        if e > len(buf) or t > 0x000FFFFF:
            break
        p = e
        n += 1
    return n, p


def main():
    segs, _ = collect(CAP)
    cli = srv = None
    for key, ss in sorted(segs.items()):
        if len(ss) < 10:
            continue
        if key[0].startswith("192."):
            cli = ss
        elif key[1] == 29000 and len(ss) > 100:
            srv = ss
    c2s_ref = open("examples/session/c2s.bin", "rb").read()
    s2c_ref = open("examples/session/s2c.bin", "rb").read()
    print("эталон в репозитории: c2s.bin %d байт, s2c.bin %d байт"
          % (len(c2s_ref), len(s2c_ref)))
    print()
    for keep in (False, True):
        name = "БЕЗ перекрытий (правильно)" if not keep else "С перекрытиями (как в файлах репозитория)"
        cbuf, cdup = build(cli, keep)
        cplain = rc4(KEY_C, cbuf[67:])
        sbuf, sdup = build(srv, keep)
        sblob = rc4(KEY_S, sbuf[82:])
        out, toks, bl = decode(sblob)
        print("%s" % name)
        print("   клиент: поток %d, дублей %d, расшифровано %d" % (len(cbuf), cdup, len(cplain)))
        print("      == c2s.bin ? %s" % ("ДА" if cplain == c2s_ref else "нет"))
        cn, cp = chain(cplain)
        print("      GNET-цепочка: %d пакетов, %d/%d байт" % (cn, cp, len(cplain)))
        print("   сервер: поток %d, дублей %d, MPPC-блоков %d, распаковано %d"
              % (len(sbuf), sdup, len(bl), len(out)))
        print("      == s2c.bin ? %s" % ("ДА" if out == s2c_ref else "нет"))
        sn, sp = chain(out)
        print("      GNET-цепочка: %d пакетов, %d/%d байт" % (sn, sp, len(out)))
        print()


if __name__ == "__main__":
    main()
