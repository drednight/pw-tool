#!/usr/bin/env python3
"""Поиск СТАТИЧЕСКОГО ключа шифрования токенного режима.

Установлено по XOR-анализу:
  * ключ одинаков для всех соединений захвата (не зависит ни от WID,
    ни от nonce токена, ни от srand сервера, ни от сервера);
  * в открытом тексте клиентского потока на позиции 2..6 лежит WID
    (XOR шифротекста с WID совпадает у обеих WID-групп).

Оракул: у верного ключа в расшифрованном потоке встречается магия
сессии `09 2c 79 81` в начале тел пакетов GNET и длинная цепочка
пакетов — как в эталонной расшифровке.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

MAGIC = bytes.fromhex("092c7981")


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


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return int.from_bytes(bytes([b & 0x1F]) + buf[p + 1:p + 4], "big"), p + 4
    return int.from_bytes(buf[p + 1:p + 5], "big"), p + 5


def score(buf):
    """Длина непрерывной цепочки GNET-пакетов и число магий."""
    p = 0
    chain = 0
    best = 0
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
        best = max(best, chain)
        p = e
    return best, magic


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    by_dir = {}
    for key, ss in segs.items():
        by_dir[key] = reassemble(ss)[1]

    conns = []
    for (a, ap, b, bp), cli in by_dir.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        srv = by_dir.get((b, bp, a, ap), b"")
        conns.append(((a, ap), cli[3:49], cli[49:], srv))

    body0 = conns[0][1]
    hello = conns[0][3]
    wid_a = body0[0:4]
    wid_b = next(b[1][0:4] for b in conns if b[1][0:4] != wid_a)

    # Проверка вывода: XOR шифротекста с WID должен совпасть у групп.
    ta = next(c[2] for c in conns if c[1][0:4] == wid_a)
    tb = next(c[2] for c in conns if c[1][0:4] == wid_b)
    print("XOR с WID: группа A = %s, группа B = %s"
          % (bytes(x ^ y for x, y in zip(ta[2:6], wid_a)).hex(),
             bytes(x ^ y for x, y in zip(tb[2:6], wid_b)).hex()))

    # Постоянный материал.
    parts = {
        "magic": MAGIC,
        "ascii-токен": hello[24:59],
        "ascii-токен+": hello[24:60],
        "GN/": b"GN/",
        "приветствие": hello[:24],
        "приветствие2": hello[:11],
        "пусто": b"",
    }
    names = list(parts)

    cands = {}
    # Прямое использование материала как ключа RC4.
    for n in names:
        cands["rc4(%s)" % n] = parts[n]
    # Производные.
    for an, bn in itertools.product(names, repeat=2):
        a, b = parts[an], parts[bn]
        cands["md5(%s+%s)" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["hmac(%s,%s)" % (an, bn)] = hmac.new(a, b, hashlib.md5).digest()
        cands["md5(%s+%s)" % (bn, an)] = hashlib.md5(b + a).digest()
    for n in names:
        cands["md5(%s)" % n] = hashlib.md5(parts[n]).digest()
    # Повторы магии до 16 байт.
    for n in (1, 2, 3, 4):
        cands["magic x%d" % n] = MAGIC * n
    print("кандидатов: %d" % len(cands))

    best = []
    for name, key in cands.items():
        chain, magic = score(rc4(key, ta[:8192]))
        if chain > 12 or magic > 0:
            best.append((chain, magic, name, key))
    best.sort(reverse=True)
    print("кандидатов с цепочкой > 12 или магией: %d" % len(best))
    for chain, magic, name, key in best[:25]:
        print("  цепочка %4d магия %3d  %-34s ключ=%s" % (chain, magic, name, key.hex()))


if __name__ == "__main__":
    main()
