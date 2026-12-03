#!/usr/bin/env python3
"""Ключевой прорыв: keystream токенного режима СТАТИЧЕСКИЙ.

XOR-разность шифротекста между двумя WID-группами точно равна XOR самих WID
на позициях 2..5. Значит:
  * keystream одинаков для всех 16 соединений (ключ не зависит ни от WID,
    ни от per-connection rand в теле токена);
  * plaintext содержит WID на позиции 2..5;
  * отсюда keystream[2:6] = f3 63 eb 9a — 32-битный оракул на ключ.

Скрипт: (1) подтверждает статичность, (2) строит карту plaintext-дельт,
(3) перебирает ключи по оракулу.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
KS_EXPECT = bytes.fromhex("f363eb9a")  # keystream[2:6]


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
    ta = [c[1] for c in conns if c[0][0:4] == WID_A]
    tb = [c[1] for c in conns if c[0][0:4] == WID_B]
    print("A=%d B=%d" % (len(ta), len(tb)))

    # 1. Статичность keystream: у всех A хвосты идентичны?
    print("хвосты A попарно идентичны:", all(t == ta[0] for t in ta))
    print("хвосты B попарно идентичны:", all(t == tb[0] for t in tb))
    print("длины хвостов A:", sorted({len(t) for t in ta}))
    print("длины хвостов B:", sorted({len(t) for t in tb}))

    n = min(len(ta[0]), len(tb[0]))
    xa = bytes(ta[0][i] ^ tb[0][i] for i in range(n))
    nz = [i for i in range(n) if xa[i]]
    print("\nненулевые позиции XOR A^B: %d" % len(nz))
    if nz:
        print("первая: %d, последняя: %d" % (nz[0], nz[-1]))
        print("первые 40:", nz[:40])
        # группировка
        runs = []
        for p in nz:
            if runs and p == runs[-1][-1] + 1:
                runs[-1].append(p)
            else:
                runs.append([p])
        print("участков: %d, длины: %s" % (len(runs), [len(r) for r in runs[:20]]))
        for r in runs[:12]:
            print("   %d..%d  xor=%s" % (r[0], r[-1], xa[r[0]:r[-1] + 1].hex()))

    # 2. Оракул: keystream[2:6]
    ks26 = bytes(ta[0][2 + i] ^ WID_A[i] for i in range(4))
    ks26b = bytes(tb[0][2 + i] ^ WID_B[i] for i in range(4))
    print("\nkeystream[2:6] из A: %s, из B: %s" % (ks26.hex(), ks26b.hex()))
    assert ks26 == ks26b, "статичность не подтверждена"

    # 3. Перебор ключей по 32-битному оракулу.
    hello = conns[0][2]
    tok0 = conns[0][0]
    idx = hello.find(b"#3000")
    ascii_tok = hello[idx:idx + 36] if idx >= 0 else b""
    parts = {
        "ascii": ascii_tok,
        "ascii_hex": ascii_tok.lstrip(b"#"),
        "ascii32": ascii_tok[1:33],
        "hello": hello[:62],
        "hello_rand": hello[11:19],
        "hello_rand8": hello[11:15],
        "GN": b"GN/",
        "srv5": bytes.fromhex("2f6b137aff"),
        "wid": WID_A,
        "widB": WID_B,
        "tok": tok0,
        "tok_nowid": tok0[4:],
        "tok32": tok0[14:46],
        "magic": bytes.fromhex("092c7981"),
        "ident": b"153909633",
    }
    names = list(parts)
    cands = {}
    for nme in names:
        v = parts[nme]
        if not v:
            continue
        cands["raw:" + nme] = v
        cands["md5:" + nme] = hashlib.md5(v).digest()
        cands["sha1:" + nme] = hashlib.sha1(v).digest()
        cands["sha256:" + nme] = hashlib.sha256(v).digest()[:16]
    for an, bn in itertools.product(names, repeat=2):
        a, b = parts[an], parts[bn]
        if not a or not b:
            continue
        cands["hmac:%s,%s" % (an, bn)] = hmac.new(a, b, hashlib.md5).digest()
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["md5:%s+%s" % (bn, an)] = hashlib.md5(b + a).digest()
    print("\nкандидатов: %d" % len(cands))
    hits = []
    for name, key in cands.items():
        ks = rc4_ks(key, 8)
        if ks[2:6] == KS_EXPECT:
            hits.append((name, key))
    print("совпадений по оракулу keystream[2:6]: %d" % len(hits))
    for name, key in hits:
        print("   %-36s ключ=%s" % (name, key.hex()))


if __name__ == "__main__":
    main()
