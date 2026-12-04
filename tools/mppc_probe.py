#!/usr/bin/env python3
"""Решающий эксперимент: зашифрован ли хвост токенного рукопожатия.

Если хвост — это просто MPPC без RC4, то разбор MPPC даст осмысленный
вывод (в эталоне так и есть: RC4 -> MPPC -> 312466 байт).

Проверяются: клиентский хвост после токена и серверный поток с байта 82
(по аналогии с эталоном) — в исходном виде, без расшифровки.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_trace import decode  # noqa: E402
from mppc_pkt import cuint  # noqa: E402


def gnet_chain(buf):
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
        n += 1
        p = e
    return n


def probe(label, data):
    out, toks, blocks = decode(data)
    print(
        "  %-34s вход %7d -> выход %7d, блоков %5d, токенов %6d, GNET-цепочка %d"
        % (label, len(data), len(out), len(blocks), len(toks), gnet_chain(out))
    )
    if out:
        print("      начало вывода: %s" % out[:32].hex(" "))
    return out


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    by_dir = {}
    for key, ss in segs.items():
        by_dir[key] = reassemble(ss)[1]

    conns = {}
    for (a, ap, b, bp), buf in by_dir.items():
        if ap == 29000 or bp != 29000:
            continue
        conns[(a, ap)] = (buf, by_dir.get((b, bp, a, ap), b""))

    print("=== КОНТРОЛЬ: эталон (известный ключ) ===")
    rsegs, _ = collect("examples/session/capture_1795785005.pcap")
    for (a, ap, b, bp), ss in rsegs.items():
        if ap == 29000:
            buf = reassemble(ss)[1]
            if len(buf) > 100000:
                from mppc_variants import rc4

                blob = rc4(bytes.fromhex("d89b0349436a60096639f9f8d38242c8"), buf[82:])
                probe("эталон: сервер RC4+MPPC", blob)
                break

    print("\n=== ТЕКУЩАЯ ЗАПИСЬ: без расшифровки ===")
    done = 0
    for cp, (cli, srv) in sorted(conns.items(), key=lambda kv: -len(kv[1][0])):
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        print("  соединение %s:%d" % (cp[0], cp[1]))
        probe("клиент: хвост после токена (49+)", cli[49:])
        probe("клиент: хвост с 49+7", cli[56:])
        probe("сервер: с байта 62", srv[62:])
        probe("сервер: с байта 82", srv[82:])
        done += 1
        if done >= 2:
            break


if __name__ == "__main__":
    main()
