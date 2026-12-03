#!/usr/bin/env python3
"""Широкий поиск ключа RC4 токенного режима.

Оракул (12 байт, известны точно — позиции WID в plaintext):
    ks[2:6]  = f3 63 eb 9a
    ks[12:16]= 5b 58 ae 76
    ks[44:48]= 19 c5 e0 25
    ks[48:52]= 69 3e 95 c0

Ключ общий для всего захвата (keystream одинаков у обеих WID-групп), значит
материал только общий: ASCII-токен аккаунта, ident, ключи эталонной сессии,
глобальные поля пакета type 71 и hello.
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

ORACLE = {
    2: 0xf3, 3: 0x63, 4: 0xeb, 5: 0x9a,
    12: 0x5b, 13: 0x58, 14: 0xae, 15: 0x76,
    44: 0x19, 45: 0xc5, 46: 0xe0, 47: 0x25,
    48: 0x69, 49: 0x3e, 50: 0x95, 51: 0xc0,
}
MAXP = 52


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


def hm(key, msg):
    return hmac.new(key, msg, hashlib.md5).digest()


def grab(path):
    """Общий материал из записи: ASCII-токен, поля hello, тело type 71."""
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    tok = b""
    hello = b""
    body71 = b""
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 49 or cli[0] != 0x84:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        if not hello:
            hello = srv[:62]
            body71 = srv[64:64 + 78]
            i = srv.find(b"#")
            tok = srv[i:].split(b"\x00")[0]
    return tok, hello, body71, bd


def classic_material(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    out = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 13 or cli[0] != 0x03:
            continue
        l1 = cli[12]
        if l1 == 0 or 13 + l1 > len(cli):
            continue
        ident = cli[3:12]
        resp = cli[13:13 + l1]
        srv = bd.get((b, bp, a, ap), b"")
        if len(srv) < 19:
            continue
        srand = srv[3:19]
        key_c = hm(ident, resp + srand)
        rest = cli[13 + l1:]
        c2s = bytes(c ^ k for c, k in zip(rest, rc4_ks(key_c, len(rest))))
        if len(c2s) < 19:
            continue
        crand = c2s[3:19]
        key_s = hm(ident, resp + crand)
        out.append({"ident": ident, "resp": resp, "srand": srand, "crand": crand,
                    "key_c": key_c, "key_s": key_s, "conn": (a, ap, b, bp)})
    return out


def main():
    path = sys.argv[1]
    tok, hello, body71, _ = grab(path)
    print("токен: %r (%d символов)" % (tok, len(tok)))
    core = tok[1:-1] if tok.endswith(b"z") else tok[1:]
    print("hex-часть: %r (%d символов)" % (core, len(core)))

    pool = {}
    pool["ident"] = b"153909633"
    pool["tok"] = tok
    pool["tok_nohash"] = tok.lstrip(b"#")
    pool["tok_noz"] = tok.rstrip(b"z")
    pool["tok_core"] = core
    pool["tok_hexstr"] = core
    for cut in (0, 2, 4):
        h = core[cut:]
        if len(h) % 2 == 0:
            try:
                pool["tokbin_%d" % cut] = bytes.fromhex(h.decode())
            except Exception:
                pass
    # глобальные поля type 71
    pool["t71_magic"] = body71[0:5]
    pool["t71_2380"] = body71[9:11]
    pool["t71_key16"] = body71[12:28]
    pool["t71_g28"] = body71[0:5] + body71[9:11] + body71[12:28]
    # глобальные поля hello
    pool["hello_mid"] = hello[17:23]
    pool["hello_head"] = hello[2:9]
    pool["hello_tail"] = hello[58:60]
    pool["magic"] = bytes.fromhex("092c7981")
    # эталонная классическая сессия
    for m in classic_material(REF_PCAP):
        for k in ("ident", "resp", "srand", "crand", "key_c", "key_s"):
            pool["ref_%s" % k] = m[k]
    pool = {k: v for k, v in pool.items() if v}
    print("базовых частей: %d" % len(pool))

    cands = {}
    for nm, v in pool.items():
        cands["raw:" + nm] = v
        cands["md5:" + nm] = hashlib.md5(v).digest()
        cands["sha1:" + nm] = hashlib.sha1(v).digest()[:16]
        cands["sha256:" + nm] = hashlib.sha256(v).digest()[:16]
        cands["sha1full:" + nm] = hashlib.sha1(v).digest()
    names = list(pool)
    for an, bn in itertools.product(names, repeat=2):
        a, b = pool[an], pool[bn]
        cands["hmac:%s|%s" % (an, bn)] = hm(a, b)
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["md5:%s+%s" % (bn, an)] = hashlib.md5(b + a).digest()
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
    print("кандидатов: %d" % len(cands))

    hits = []
    for name, key in cands.items():
        k = rc4_ks(key, MAXP)
        if all(k[p] == v for p, v in ORACLE.items()):
            hits.append((name, key))
    print("СОВПАДЕНИЙ: %d" % len(hits))
    for name, key in hits:
        print("   %-44s ключ=%s" % (name, key.hex()))
    if not hits:
        # частичная проверка: только 4 байта ks[2:6]
        weak = []
        for name, key in cands.items():
            k = rc4_ks(key, 6)
            if k[2:6] == bytes(ORACLE[p] for p in (2, 3, 4, 5)):
                weak.append((name, key))
        print("слабых (ks[2:6]): %d" % len(weak))
        for name, key in weak[:20]:
            print("   %-44s ключ=%s" % (name, key.hex()))


if __name__ == "__main__":
    main()
