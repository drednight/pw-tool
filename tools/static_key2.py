#!/usr/bin/env python3
"""Поиск статического ключа шифрования токенного режима (ограниченный).

Установлено:
  * keystream ОДИН И ТОТ ЖЕ для всех 16 соединений захвата;
  * plaintext хвоста клиента содержит WID на позициях 2..6 и 12..16
    (XOR-разность между WID-группами в шифротексте == XOR WID).

Оракул (не зависит от предположений о формате):
  RC4(ключ, хвост клиента) -> длинная цепочка GNET-пакетов и магия
  `09 2c 79 81` в телах пакетов (как в эталонной расшифровке).
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

MAGIC = bytes.fromhex("092c7981")


def rc4_keystream(key, n):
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


def rc4(key, data):
    return bytes(b ^ k for b, k in zip(data, rc4_keystream(key, len(data))))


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
    p = 0
    chain = 0
    best = 0
    magic = 0
    npkt = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        if size < 0 or size > 100000 or q2 + size > len(buf) or t > 0x000FFFFF:
            break
        if buf[q2:q2 + 4] == MAGIC:
            magic += 1
        npkt += 1
        chain += 1
        best = max(best, chain)
        p = q2 + size
    return best, magic, npkt


def load(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    conns = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        conns.append((cli[3:49], cli[49:], bd.get((b, bp, a, ap), b"")))
    return conns


def main():
    path = sys.argv[1]
    conns = load(path)
    tok0, tail0, srv0 = conns[0]
    print("соединений: %d, длина хвоста: %d" % (len(conns), len(tail0)))

    hello = srv0
    # ASCII-токен и прочие константы из серверного приветствия.
    idx = hello.find(b"3000")
    ascii_tok = hello[idx:idx + 34] if idx >= 0 else b""
    print("ascii-токен: %r" % ascii_tok)

    base = {
        "ascii32": ascii_tok[:32],
        "ascii34": ascii_tok,
        "ascii_noz": ascii_tok.rstrip(b"z"),
        "GN": b"GN/",
        "srv5": bytes.fromhex("2f6b137aff"),
        "hello": hello[:60],
        "hello_tail": hello[24:],
        "wid": tok0[0:4],
        "tokbody": tok0,
        "tok32": tok0[14:46],
        "empty": b"",
    }
    names = list(base)

    cands = {}
    for n in names:
        v = base[n]
        if not v:
            continue
        cands["raw:" + n] = v
        cands["md5:" + n] = hashlib.md5(v).digest()
        cands["sha1:" + n] = hashlib.sha1(v).digest()
        cands["md5:16:" + n] = hashlib.md5(v).digest()[:16]
    for an, bn in itertools.product(names, repeat=2):
        a, b = base[an], base[bn]
        if not a or not b:
            continue
        cands["hmac:%s,%s" % (an, bn)] = hmac.new(a, b, hashlib.md5).digest()
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["md5:%s+%s" % (bn, an)] = hashlib.md5(b + a).digest()
    print("кандидатов ключей: %d" % len(cands))

    data = tail0[:20000]
    best = []
    for name, key in cands.items():
        ks = rc4_keystream(key, len(data))
        pt = bytes(b ^ k for b, k in zip(data, ks))
        chain, magic, npkt = score(pt)
        # Слабый оракул: WID в plaintext на позициях 2..6 и 12..16.
        widhit = sum(
            1
            for off in (2, 12)
            if pt[off:off + 4] in (b"\x00\x13\xce\xd1", b"\x7b\x60\xe1\x30")
        )
        if chain > 5 or magic > 0 or widhit:
            best.append((chain, magic, widhit, name, key))
    best.sort(reverse=True)
    print("кандидатов с признаками: %d" % len(best))
    for chain, magic, widhit, name, key in best[:30]:
        print(
            "  цепочка %4d магия %3d wid %d/2  %-32s ключ=%s"
            % (chain, magic, widhit, name, key.hex())
        )


if __name__ == "__main__":
    main()
