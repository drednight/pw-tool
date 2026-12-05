#!/usr/bin/env python3
"""Ограниченный поиск ключа токенного режима.

Оракул (дёшев и точен): в эталоне расшифрованный клиентский поток
начинается с `02 12 10` (сообщение с 16-байтным случайным числом),
а сам ключевой поток RC4 зависит только от ключа. Значит для верного
ключа `rc4(key, ct[0:3]) == b'\\x02\\x12\\x10'`. Проверка идёт сразу по
всем 16 соединениям сразу.

Ограничение из структуры: ключ не зависит от nonce токена и не зависит
от srand сервера (шифротексты совпадают при разных nonce/srand).
Значит перебираются только постоянные величины: WID, магия, тип,
ASCII-токен сессии и ident эталонной сессии.
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

PREFIX = bytes.fromhex("021210")


def rc4_ks(key, n):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(s[si + sj & 0xFF])
    return bytes(out)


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
        body = cli[3:49]
        conns.append(((a, ap), body, cli[49:], srv))

    # Постоянные величины (одинаковые для всех соединений).
    b0 = conns[0][1]
    wid = b0[0:4]
    magic = b0[4:8]
    hello = conns[0][3]
    ascii_tok = hello[24:59]
    hellorand = hello[11:19]
    print("WID=%s magic=%s ascii=%r hellorand=%s"
          % (wid.hex(), magic.hex(), ascii_tok.decode(), hellorand.hex()))

    parts = {
        "wid4": wid,
        "magic": magic,
        "ascii": ascii_tok,
        "hellorand": hellorand,
        "ident-эталон": b"000000001",
        "resp-эталон": b"9b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830",
        "строка-wid": str(int.from_bytes(wid, "big")).encode(),
        "hex-wid": wid.hex().encode(),
        "пусто": b"",
    }
    names = list(parts)

    cands = {}
    for an in names:
        for bn in names:
            a, b = parts[an], parts[bn]
            cands["hmac(%s,%s)" % (an, bn)] = hmac.new(a, b, hashlib.md5).digest()
            cands["md5(%s+%s)" % (an, bn)] = hashlib.md5(a + b).digest()
            cands["md5(%s+%s)" % (bn, an)] = hashlib.md5(b + a).digest()
    for an in names:
        cands["md5(%s)" % an] = hashlib.md5(parts[an]).digest()
    print("кандидатов ключей: %d" % len(cands))

    # Оракул: у верного ключа первые 3 байта расшифровки == 02 12 10.
    hits = []
    for name, key in cands.items():
        ok = 0
        for _, _, tail, _ in conns:
            ks = rc4_ks(key, 3)
            if bytes(a ^ b for a, b in zip(tail[:3], ks)) == PREFIX:
                ok += 1
        if ok:
            hits.append((ok, name, key))
    hits.sort(reverse=True)
    print("совпадений префикса: %d" % len(hits))
    for ok, name, key in hits[:20]:
        print("  %2d/%d  %-40s ключ=%s" % (ok, len(conns), name, key.hex()))

    # Второй оракул: цепочка GNET после расшифровки.
    if not hits:
        print("\nпрефикс не найден, проверяю цепочку GNET для всех кандидатов...")
        best = []
        for name, key in cands.items():
            for cp, body, tail, srv in conns[:3]:
                ks = rc4_ks(key, 4096)
                plain = bytes(a ^ b for a, b in zip(tail[:4096], ks))
                p = 0
                chain = 0
                while p < len(plain):
                    if plain[p] < 0x80:
                        size = plain[p + 1] if p + 1 < len(plain) else 0
                        e = p + 2 + size
                    else:
                        break
                    if e > len(plain):
                        break
                    chain += 1
                    p = e
                best.append((chain, name, key))
        best.sort(reverse=True)
        for chain, name, key in best[:10]:
            print("  цепочка %3d  %-40s ключ=%s" % (chain, name, key.hex()))


if __name__ == "__main__":
    main()
