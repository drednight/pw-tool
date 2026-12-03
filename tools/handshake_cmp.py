#!/usr/bin/env python3
"""Сравнить рукопожатие эталона и записи.

Печатает начало потоков в обе стороны, разбирая открытый текст на пакеты
GNET (тип, размер). Показывает, чем версия протокола в записи отличается
от эталона.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

MAGIC = bytes.fromhex("092c7981")


def build(segs):
    """Склеить сегменты направления по порядку seq (с пропусками)."""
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


def describe(buf, label, limit=200):
    print("--- %s: %d байт" % (label, len(buf)))
    p = 0
    for _ in range(8):
        try:
            t, q = cuint(buf, p)
            s, q2 = cuint(buf, q)
        except Exception:
            break
        end = q2 + s
        if end > len(buf):
            print(
                "    off=%-6d type=%-8d size=%-7d <тело не целиком (%d из %d)> %s"
                % (p, t, s, len(buf) - q2, s, buf[q2 : q2 + 16].hex(" "))
            )
            break
        body = buf[q2:end]
        printable = all(32 <= c < 127 for c in body) if body else True
        print(
            "    off=%-6d type=%-8d size=%-7d %s%s"
            % (
                p,
                t,
                s,
                body[:32].hex(" "),
                ("  ASCII=%r" % body[:64].decode("ascii", "replace"))
                if printable
                else "",
            )
        )
        p = end
    i = buf.find(MAGIC)
    if i >= 0:
        print("    магия по смещению %d, перед ней: %s" % (i, buf[max(0, i - 8) : i].hex(" ")))


def main():
    for path in sys.argv[1:]:
        print("=========== %s" % path)
        segs, _ = collect(path)
        # Соединение: пара (ip,port) -> (dir1, dir2)
        conns = {}
        for (a, ap, b, bp), ss in segs.items():
            conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
        # клиентские соединения: порт клиента не 29000
        items = []
        for dirs in conns.values():
            for (ip, port) in dirs:
                if port != 29000:
                    items.append((dirs, (ip, port)))
                    break
        # сортировка по размеру клиентского потока
        def size_of(item):
            key, cp = item
            return len(build(key[cp])) if cp in key else 0

        items.sort(key=size_of, reverse=True)
        for key, cp in items[:3]:
            sp = next(p for p in key if p != cp)
            print("  соединение %s:%d <-> %s:%d" % (cp[0], cp[1], sp[0], sp[1]))
            if cp in key:
                describe(build(key[cp])[:300], "клиент")
            if sp in key:
                describe(build(key[sp])[:300], "сервер")


if __name__ == "__main__":
    main()
