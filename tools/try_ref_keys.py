#!/usr/bin/env python3
"""Проверить, подходят ли ключи эталонной сессии к текущей записи.

В записи рукопожатие другое (`0x451` вместо `03 41`), но токен в
приветствии сервера — тот же самый. Если ключи выводятся на сессию, они
должны подойти. Скрипт перебирает сдвиг ключевого потока в обе стороны и
оценивает результат: длину непрерывной цепочки GNET и число пакетов с
магией сессии.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

MAGIC = bytes.fromhex("092c7981")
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


def score(buf):
    """Цепочка GNET-пакетов и число пакетов с магией сессии."""
    p = 0
    chain = 0
    covered = 0
    magic = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        e = q2 + size
        if e > len(buf) or t > 0x000FFFFF:
            break
        if buf[q2 : q2 + 4] == MAGIC:
            magic += 1
        chain += 1
        covered = e
        p = e
    return chain, covered, magic


def best_for(buf, key, max_skip):
    best = (0, 0, 0, -1)
    for skip in range(0, max_skip):
        plain = rc4(key, buf[skip:])
        c, cov, m = score(plain)
        if (c, m, cov) > (best[0], best[2], best[1]):
            best = (c, cov, m, skip)
    return best


def main():
    path = sys.argv[1]
    max_skip = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    items = []
    for dirs in conns.values():
        for (ip, port) in dirs:
            if port != 29000:
                items.append((dirs, (ip, port)))
                break

    def size_of(item):
        dirs, cp = item
        return len(build(dirs[cp])) if cp in dirs else 0

    items.sort(key=size_of, reverse=True)
    for dirs, cp in items[:4]:
        sp = next(p for p in dirs if p != cp)
        print("=== %s:%d <-> %s:%d" % (cp[0], cp[1], sp[0], sp[1]))
        for label, key, peer in (("клиент", KEY_C, cp), ("сервер", KEY_S, sp)):
            if peer not in dirs:
                continue
            buf = build(dirs[peer])
            c, cov, m, skip = best_for(buf, key, max_skip)
            print(
                "    %-7s сдвиг %3d  цепочка %4d  покрытие %8d  магия %d"
                % (label, skip, c, cov, m)
            )


if __name__ == "__main__":
    main()
