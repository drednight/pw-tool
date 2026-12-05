#!/usr/bin/env python3
"""Проверка ключей из пакета type 71 по оракулу keystream."""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
WID_SPANS = [(2, 6), (12, 16), (44, 48)]


def rc4_ks(key, n):
    s = list(range(256))
    j = 0
    kl = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % kl]) & 0xFF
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


def oracle(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    ca = cb = body = None
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 49 or cli[0] != 0x84:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        if ca is None and cli[3:7] == WID_A:
            ca = cli[49:]
            body = srv[64:64 + 78]
        if cb is None and cli[3:7] == WID_B:
            cb = cli[49:]
    ks = {}
    for s, e in WID_SPANS:
        for p in range(s, e):
            ks[p] = ca[p] ^ WID_A[p - s]
            assert ks[p] == cb[p] ^ WID_B[p - s]
    return ks, body


def main():
    path = sys.argv[1]
    ks, body = oracle(path)
    print("оракул: " + " ".join("ks[%d]=%02x" % (p, ks[p]) for p in sorted(ks)))
    print("тело type71: %s" % body.hex(" "))

    parts = {}
    for i in range(len(body)):
        parts["b%d" % i] = body[i:]
    for i in range(len(body)):
        for j in range(i + 1, len(body) + 1):
            if j - i <= 24:
                parts["b%d:%d" % (i, j)] = body[i:j]
    # осмысленные блоки
    parts["key16"] = body[12:28]
    parts["magic5"] = body[0:5]
    parts["head11"] = body[0:11]
    parts["global28"] = body[0:5] + body[9:11] + body[12:28]
    parts["global26"] = body[0:5] + body[9:11] + body[12:28] + body[28:31]

    names = list(parts)
    cands = {}
    for nm in names:
        v = parts[nm]
        cands["raw:" + nm] = v
        cands["md5:" + nm] = hashlib.md5(v).digest()
        cands["sha1:" + nm] = hashlib.sha1(v).digest()
        cands["sha256:" + nm] = hashlib.sha256(v).digest()[:16]
    for an, bn in itertools.product(names, repeat=2):
        a, b = parts[an], parts[bn]
        cands["hmac:%s,%s" % (an, bn)] = hmac.new(a, b, hashlib.md5).digest()
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
    print("кандидатов: %d" % len(cands))
    hits = []
    for name, key in cands.items():
        k = rc4_ks(key, 48)
        if all(k[p] == ks[p] for p in ks):
            hits.append((name, key))
    print("совпадений по оракулу: %d" % len(hits))
    for name, key in hits:
        print("   %-40s ключ=%s" % (name, key.hex()))
    weak = []
    for name, key in cands.items():
        k = rc4_ks(key, 6)
        if k[2:6] == bytes(ks[p] for p in range(2, 6)):
            weak.append((name, key))
    print("слабых (ks[2:6]): %d" % len(weak))
    for name, key in weak[:20]:
        print("   %-40s ключ=%s" % (name, key.hex()))


if __name__ == "__main__":
    main()
