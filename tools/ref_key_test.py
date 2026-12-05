#!/usr/bin/env python3
"""Проверить, не подходят ли ключи эталонной сессии к текущей записи.

Наблюдение: у части соединений текущей записи шифротекст клиента
совпадает с шифротекстом эталона байт в байт. Если ключ тот же, то и
открытый текст должен совпасть с эталонным `c2s.bin`.

Скрипт расшифровывает поток клиента ключом эталона и сравнивает с
`examples/session/c2s.bin`.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402

KEY_C = bytes.fromhex("b23cf8bfb3929930a81b4d87ed36418c")
REF_C2S = open("examples/session/c2s.bin", "rb").read()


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


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        cli = build(dirs[cp])
        if len(cli) < 60:
            continue
        # Токен 0x451: заголовок 3 байта + 46 байт тела.
        if cli[0] != 0x84 or cli[1] != 0x51:
            continue
        tail = cli[49:]
        plain = rc4(KEY_C, tail)
        same = 0
        for i in range(min(len(plain), len(REF_C2S))):
            if plain[i] == REF_C2S[i]:
                same += 1
        print(
            "%s:%d  расшифровано %d байт, совпало с эталоном %d"
            % (cp[0], cp[1], len(plain), same)
        )
        print("    первые 32: %s" % plain[:32].hex(" "))
        print("    эталон   : %s" % REF_C2S[:32].hex(" "))


if __name__ == "__main__":
    main()
