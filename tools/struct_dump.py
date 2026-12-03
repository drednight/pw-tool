#!/usr/bin/env python3
"""Структура потоков: эталон (classic) против токенных соединений текущей записи."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return int.from_bytes(bytes([b & 0x1F]) + buf[p + 1:p + 4], "big"), p + 4
    return int.from_bytes(buf[p + 1:p + 5], "big"), p + 5


def packets(buf, limit=25):
    p = 0
    out = []
    while p < len(buf) and len(out) < limit:
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            out.append(("!!", p, len(buf) - p, b""))
            break
        body = buf[q2:q2 + size]
        out.append((t, p, size, body))
        p = q2 + size
    return out, p


def dump_ref():
    ref = open("/home/user/pw-tool/examples/session/c2s.bin", "rb").read()
    print("=== эталон c2s.bin (%d байт) ===" % len(ref))
    pk, _ = packets(ref, 20)
    for t, p, size, body in pk:
        print("  off=%-6d kind=%-6d size=%-5d body=%s" % (p, t, size, body[:24].hex(" ")))
    print("  байты 60..140: %s" % ref[60:140].hex(" "))
    s2c = open("/home/user/pw-tool/examples/session/s2c.bin", "rb").read()
    print("\n=== эталон s2c.bin (%d байт) ===" % len(s2c))
    print("  первые 96: %s" % s2c[:96].hex(" "))


def dump_current(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    tok = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        tok.append(((a, ap, b, bp), cli, bd.get((b, bp, a, ap), b"")))
    print("\n=== текущая запись: токенных соединений %d ===" % len(tok))
    for (conn, cli, srv) in tok[:3]:
        print("\n-- соединение %s:%d -> %s:%d" % conn)
        print("  клиент (первые 64): %s" % cli[:64].hex(" "))
        print("  клиент после токена: %s" % cli[49:49 + 64].hex(" "))
        print("  сервер (первые 128): %s" % srv[:128].hex(" "))
        print("  сервер (128..256): %s" % srv[128:256].hex(" "))
    # Все клиентские хвосты: первые 8 байт
    print("\nпервые 8 байт клиентского хвоста по всем токенным соединениям:")
    for (conn, cli, srv) in tok:
        print("   %s:%d  %s  len=%d" % (conn[0], conn[1], cli[49:57].hex(" "), len(cli) - 49))
    print("\nпервые 8 байт серверного потока после 62:")
    for (conn, cli, srv) in tok:
        print("   %s:%d  %s  len=%d" % (conn[0], conn[1], srv[62:70].hex(" "), len(srv)))


if __name__ == "__main__":
    dump_ref()
    dump_current(sys.argv[1])
