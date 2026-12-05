#!/usr/bin/env python3
"""Финальный широкий перебор производных ключа по 16-байтовому оракулу.

Оракул: ks[2:6], ks[12:16], ks[44:48], ks[48:52] — позиции WID в plaintext.
Пул материала: ASCII-токен (все формы), поля hello, пакет type 71 (классический
и токенный), srand из записи, ident, эталонная сессия.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
REF_PCAP = "/home/user/pw-tool/examples/session/capture_1795785005.pcap"
ORA = {}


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


def hm(k, m):
    return hmac.new(k, m, hashlib.md5).digest()


def grab(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    tok = hello = b""
    body71_tok = body71_cls = blob = b""
    c102 = s102 = b""
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        if len(cli) >= 49 and cli[0] == 0x84:
            if not body71_tok:
                hello = srv[:62]
                body71_tok = srv[64:142]
                i = srv.find(b"#")
                tok = srv[i:].split(b"\x00")[0]
                blob = cli[17:49]
        elif ap == 60555:
            c102 = cli
            s102 = srv
    body71_cls = s102[22:102]
    return tok, hello, body71_tok, body71_cls, blob, c102, s102


def ref_mat():
    segs, _ = collect(REF_PCAP)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    out = {}
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 13 or cli[0] != 0x03:
            continue
        l1 = cli[12]
        ident = cli[3:12]
        resp = cli[13:13 + l1]
        srv = bd.get((b, bp, a, ap), b"")
        i = srv.find(b"\x02\x12\x10")
        srand = srv[i + 3:i + 19]
        out = {"ident": ident, "resp": resp, "srand": srand}
        break
    return out


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    ca = cb = None
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 49 or cli[0] != 0x84:
            continue
        if cli[3:7] == WID_A and ca is None:
            ca = cli[49:]
        if cli[3:7] == WID_B and cb is None:
            cb = cli[49:]
    for s, e in ((2, 6), (12, 16), (44, 48), (48, 52)):
        for p in range(s, e):
            ORA[p] = ca[p] ^ WID_A[p - s]

    tok, hello, b71t, b71c, blob, c102, s102 = grab(path)
    rm = ref_mat()
    srand_new = s102[3:19]
    core = tok[1:-1]
    pool = {}
    pool["ident"] = rm["ident"]
    pool["resp"] = rm["resp"]
    pool["srand_new"] = srand_new
    pool["srand_ref"] = rm["srand"]
    pool["tok"] = tok
    pool["tok_core"] = core
    for cut in range(0, 5):
        h = core[cut:]
        if len(h) % 2 == 0 and h:
            pool["tokbin%d" % cut] = bytes.fromhex(h.decode())
    pool["hello_mid"] = hello[17:23]
    pool["hello_head"] = hello[2:9]
    pool["b71t_key16"] = b71t[12:28]
    pool["b71t_g28"] = b71t[0:5] + b71t[9:11] + b71t[12:28]
    pool["b71c_all"] = b71c
    pool["b71c_key16"] = b71c[12:28]
    pool["b71c_g28"] = b71c[0:5] + b71c[9:11] + b71c[12:28]
    pool["blob32"] = blob
    pool["blob16"] = blob[16:]
    pool["magic"] = bytes.fromhex("092c7981")
    pool["widA"] = WID_A
    pool = {k: v for k, v in pool.items() if v}
    names = list(pool)
    cands = {}
    for nm in names:
        v = pool[nm]
        cands["raw:" + nm] = v
        cands["md5:" + nm] = hashlib.md5(v).digest()
        cands["sha1:" + nm] = hashlib.sha1(v).digest()
        cands["sha256:" + nm] = hashlib.sha256(v).digest()[:16]
    for an, bn in itertools.product(names, repeat=2):
        a, b = pool[an], pool[bn]
        cands["hmac:%s|%s" % (an, bn)] = hm(a, b)
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["md5:%s+%s" % (bn, an)] = hashlib.md5(b + a).digest()
    for an, bn, cn in itertools.product(names, repeat=3):
        if an == bn or bn == cn or an == cn:
            continue
        cands["hmac3:%s|%s|%s" % (an, bn, cn)] = hm(pool[an], pool[bn] + pool[cn])
    print("базовых частей: %d, кандидатов: %d" % (len(pool), len(cands)))
    hits = []
    for name, key in cands.items():
        k = rc4_ks(key, 52)
        if all(k[p] == v for p, v in ORA.items()):
            hits.append((name, key))
    print("СОВПАДЕНИЙ: %d" % len(hits))
    for name, key in hits:
        print("   %-40s ключ=%s" % (name, key.hex()))


if __name__ == "__main__":
    main()
