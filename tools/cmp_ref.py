#!/usr/bin/env python3
"""Сравнить потоки эталонной и текущей записи байт в байт.

Если серверное приветствие и srand совпадают, то сервер принадлежит той же
сессии, и ключи сервера выводятся из известного материала.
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


def cmp_prefix(a, b, label):
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    print("  %s: общий префикс %d байт (длины %d и %d)" % (label, i, len(a), len(b)))
    if i < n:
        lo = max(0, i - 16)
        print("    эталон [%d:%d] = %s" % (lo, i + 32, a[lo : i + 32].hex(" ")))
        print("    текущ. [%d:%d] = %s" % (lo, i + 32, b[lo : i + 32].hex(" ")))
    return i


def main():
    ref = streams("examples/session/capture_1795785005.pcap")
    cur = streams(sys.argv[1])
    print("эталонные потоки:")
    for k, v in sorted(ref.items()):
        if v:
            print("   %s:%d -> %d байт" % (k[0], k[1], len(v)))
    print("текущие потоки (первые 6):")
    for k, v in sorted(cur.items(), key=lambda kv: -len(kv[1]))[:6]:
        if v:
            print("   %s:%d -> %d байт" % (k[0], k[1], len(v)))

    ref_srv = next(v for k, v in ref.items() if k[1] == 29000 and v)
    ref_cli = next(v for k, v in ref.items() if k[1] != 29000 and v)
    print("\nсравнение серверных потоков:")
    for k, v in sorted(cur.items(), key=lambda kv: -len(kv[1])):
        if k[1] == 29000 and v:
            cmp_prefix(ref_srv, v, "%s:%d" % (k[0], k[1]))
            break
    print("\nсравнение клиентских потоков:")
    for k, v in sorted(cur.items(), key=lambda kv: -len(kv[1])):
        if k[1] != 29000 and v:
            cmp_prefix(ref_cli, v, "%s:%d" % (k[0], k[1]))
            break
    print("\nэталонный клиент, первые 96 байт:")
    print("   %s" % ref_cli[:96].hex(" "))
    print("эталонный сервер, первые 96 байт:")
    print("   %s" % ref_srv[:96].hex(" "))


if __name__ == "__main__":
    main()
