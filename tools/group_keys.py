#!/usr/bin/env python3
"""Проверить, общий ли ключ у соединений одной группы.

Если после рукопожатия идёт зашифрованный поток, то у соединений с
ОДНИМ ключом шифротекст совпадает (если совпадает открытый текст).
Сравниваем соединения попарно и считаем, сколько байт после рукопожатия
совпадает.
"""
import sys
from collections import defaultdict

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402
from mppc_pkt import cuint  # noqa: E402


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


def token_len(buf):
    """Длина первого пакета клиента (рукопожатие)."""
    try:
        t, q = cuint(buf, 0)
        size, q2 = cuint(buf, q)
    except Exception:
        return 0
    return (q2 + size) if q2 + size <= len(buf) else 0


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    groups = defaultdict(list)
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        buf = build(dirs[cp])
        if len(buf) < 60:
            continue
        try:
            t, q = cuint(buf, 0)
            size, q2 = cuint(buf, q)
        except Exception:
            continue
        if t != 0x451:
            continue
        body = buf[q2 : q2 + size]
        wid = body[0:4]
        groups[wid].append((cp, buf[q2 + size :]))
    for wid, items in groups.items():
        print("группа WID %s: соединений %d" % (wid.hex(), len(items)))
        for i in range(len(items)):
            for j in range(i + 1, len(items)):
                a, ba = items[i]
                b, bb = items[j]
                n = min(len(ba), len(bb), 400)
                same = sum(1 for k in range(n) if ba[k] == bb[k])
                print(
                    "    %s:%d <-> %s:%d: совпало %d из %d байт"
                    % (a[0], a[1], b[0], b[1], same, n)
                )


if __name__ == "__main__":
    main()
