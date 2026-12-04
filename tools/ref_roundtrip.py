#!/usr/bin/env python3
"""Полная сверка эталонной сессии: расшифровка записи и сравнение с файлами.

Показывает, что даёт корректный (потоковый) разбор MPPC и чем он отличается
от сохранённого в репозитории `examples/session/s2c.bin`.
"""
import hashlib
import hmac
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_ref import decode, reference_blob, reference_plain  # noqa: E402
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


def gnet_chain(buf):
    """Строгая цепочка GNET-пакетов: сколько байт разбирается без остатка."""
    p = 0
    n = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        end = q2 + size
        if end > len(buf) or t > 0x000FFFFF:
            break
        p = end
        n += 1
    return n, p


def main():
    segs, _ = collect(CAP)
    cli = srv = None
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 1000:
            continue
        if key[0].startswith("192."):
            cli = (chunks, buf)
        else:
            srv = (chunks, buf)
    print("клиентский поток: %d байт, серверный: %d байт" % (len(cli[1]), len(srv[1])))

    # --- клиент: RC4 от второго чанка ---
    c_chunks, c_buf = cli
    plain_c = bytearray()
    rc = rc4(KEY_C, b"".join(p for _, p in c_chunks[1:]))
    plain_c += rc
    print("клиент после RC4: %d байт" % len(plain_c))
    c2s = open("examples/session/c2s.bin", "rb").read()
    print("c2s.bin            : %d байт" % len(c2s))
    # ищем, с какого смещения совпадает
    hit = plain_c.find(c2s[:64])
    print("c2s.bin найден в расшифрованном потоке со смещения %d" % hit)
    if hit >= 0:
        seg = plain_c[hit:hit + len(c2s)]
        print("совпадение с c2s.bin: %s (%d/%d байт)" % (
            "ДА" if seg == c2s else "нет",
            sum(1 for a, b in zip(seg, c2s) if a == b), len(c2s)))

    # --- сервер: RC4 с 82-го байта, затем MPPC ---
    s_chunks, s_buf = srv
    blob = rc4(KEY_S, s_buf[82:])
    out, toks, bl = decode(blob)
    blocks = len(bl)
    s2c = open("examples/session/s2c.bin", "rb").read()
    print()
    print("корректный разбор MPPC: %d байт, блоков %d" % (len(out), blocks))
    print("сохранённый s2c.bin    : %d байт" % len(s2c))
    n, p = gnet_chain(out)
    print("GNET-цепочка нашего разбора: %d пакетов, %d/%d байт" % (n, p, len(out)))
    n2, p2 = gnet_chain(s2c)
    print("GNET-цепочка s2c.bin        : %d пакетов, %d/%d байт" % (n2, p2, len(s2c)))
    print()
    print("первое расхождение: %s" % next(
        ("на %d" % i for i in range(min(len(out), len(s2c))) if out[i] != s2c[i]),
        "нет"))


if __name__ == "__main__":
    main()
