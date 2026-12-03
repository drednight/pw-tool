#!/usr/bin/env python3
"""Сопоставить текущую запись с эталонным расшифрованным потоком.

Если протокол тот же, то шифротекст текущей записи отличается от
известного открытого текста эталона на величину, равную разности
открытых текстов. Если открытые тексты совпадают в начале, то XOR
даст нули или почти нули.

Печатаются:
  * первые 64 байта каждого потока;
  * позиции, где XOR текущего шифротекста и эталона равен нулю;
  * сама разность.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402


def build(segs):
    data = sorted([s for s in segs if s[2]], key=lambda s: s[0])
    if not data:
        return b""
    base = data[0][0]
    buf = bytearray()
    for seq, flags, payload, ts in data:
        s = seq - base
        if s > len(buf):
            buf.extend(b"\x00" * (s - len(buf)))
        skip = max(0, len(buf) - s)
        if skip < len(payload):
            buf.extend(payload[skip:])
    return bytes(buf)


def streams(path):
    segs, _ = collect(path)
    out = {}
    for (a, ap, b, bp), ss in segs.items():
        out[(a, ap)] = build(ss)
        out[(b, bp)] = build(ss)
    return out


def zero_positions(a, b, limit=4096):
    n = min(len(a), len(b), limit)
    return [i for i in range(n) if a[i] == b[i]]


def main():
    cur = streams(sys.argv[1])
    ref_c2s = open("examples/session/c2s.bin", "rb").read()
    ref_s2c = open("examples/session/s2c.bin", "rb").read()

    # Текущий клиент: поток, начинающийся с токена 0x451.
    clients = sorted(
        [(k, v) for k, v in cur.items() if k[1] != 29000 and len(v) > 200],
        key=lambda kv: -len(kv[1]),
    )
    servers = sorted(
        [(k, v) for k, v in cur.items() if k[1] == 29000 and len(v) > 200],
        key=lambda kv: -len(kv[1]),
    )
    ck, cstream = clients[0]
    sk, sstream = servers[0]
    ctail = cstream[49:]
    stail = sstream[65:]
    print("клиент %s:%d, хвост %d байт" % (ck[0], ck[1], len(ctail)))
    print("сервер %s:%d, хвост %d байт" % (sk[0], sk[1], len(stail)))

    print("\nсравнение клиента с эталонным c2s.bin:")
    print("  текущий : %s" % ctail[:48].hex(" "))
    print("  эталон  : %s" % ref_c2s[:48].hex(" "))
    diff = bytes(a ^ b for a, b in zip(ctail, ref_c2s))
    print("  XOR     : %s" % diff[:48].hex(" "))
    z = zero_positions(ctail, ref_c2s)
    print("  нулевых позиций в первых 4096: %d" % len(z))
    print("  первые 20: %s" % z[:20])

    print("\nсравнение сервера с эталонным s2c.bin:")
    print("  текущий : %s" % stail[:48].hex(" "))
    print("  эталон  : %s" % ref_s2c[:48].hex(" "))
    diff = bytes(a ^ b for a, b in zip(stail, ref_s2c))
    print("  XOR     : %s" % diff[:48].hex(" "))
    z = zero_positions(stail, ref_s2c)
    print("  нулевых позиций в первых 4096: %d" % len(z))
    print("  первые 20: %s" % z[:20])


if __name__ == "__main__":
    main()
