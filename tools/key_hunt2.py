#!/usr/bin/env python3
"""Перебор кандидатов ключа по 12-байтовому оракулу keystream.

Оракул (см. tools/ks_global.py): ks[2:6], ks[12:16], ks[44:48] — позиции,
где в plaintext лежит WID. Значения одинаковы для обеих WID-групп и для всех
16 токенных соединений -> keystream один на весь захват.

Кандидаты: материал эталонной классической сессии (ключи, ident, resp, srand,
crand), ASCII-токен из hello, их производные.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
WID_SPANS = [(2, 6), (12, 16), (44, 48)]
REF_PCAP = "/home/user/pw-tool/examples/session/capture_1795785005.pcap"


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


def oracle_from(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    ca = cb = None
    hello = b""
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 49 or cli[0] != 0x84:
            continue
        if cli[3:7] == WID_A and ca is None:
            ca = cli[49:]
        if cli[3:7] == WID_B and cb is None:
            cb = cli[49:]
        if not hello:
            hello = bd.get((b, bp, a, ap), b"")
    ks = {}
    for s, e in WID_SPANS:
        for p in range(s, e):
            ks[p] = ca[p] ^ WID_A[p - s]
            assert ks[p] == cb[p] ^ WID_B[p - s]
    tok = hello[hello.find(b"#"):].split(b"\x00")[0]
    return ks, tok, bd


def classic_material(path):
    """Достать ident/resp/srand/crand и ключи классической сессии."""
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
        srv = bd.get((b, bp, a, bp and ap or ap), b"")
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
    ks, tok, _ = oracle_from(path)
    print("ASCII-токен: %r" % tok)
    print("оракул: " + " ".join("ks[%d]=%02x" % (p, ks[p]) for p in sorted(ks)))

    parts = {}
    for m in classic_material(REF_PCAP):
        tag = "ref%d" % m["conn"][1]
        for k, v in m.items():
            if isinstance(v, bytes):
                parts["%s_%s" % (tag, k)] = v
    # ASCII-токен и его части
    parts["tok_full"] = tok
    parts["tok_nohash"] = tok.lstrip(b"#")
    parts["tok_noz"] = tok.rstrip(b"z")
    hexpart = tok.lstrip(b"#").rstrip(b"z")
    parts["tok_hexstr"] = hexpart
    try:
        parts["tok_bin"] = bytes.fromhex(hexpart.decode())
    except Exception:
        pass
    for i in range(len(hexpart) - 31):
        try:
            parts["tokbin_%d" % i] = bytes.fromhex(hexpart[i:i + 32].decode())
        except Exception:
            pass
    for i in range(len(tok)):
        parts["toksub_%d" % i] = tok[i:]
    # magic и WID
    parts["magic"] = bytes.fromhex("092c7981")
    parts["widA"] = WID_A
    parts["widB"] = WID_B

    names = list(parts)
    cands = {}
    for nm in names:
        v = parts[nm]
        if not v:
            continue
        cands["raw:" + nm] = v
        cands["md5:" + nm] = hashlib.md5(v).digest()
        cands["sha1:" + nm] = hashlib.sha1(v).digest()
        cands["sha256:" + nm] = hashlib.sha256(v).digest()[:16]
        cands["sha512:" + nm] = hashlib.sha512(v).digest()[:16]
        cands["sha1_16:" + nm] = hashlib.sha1(v).digest()[:16]
        cands["sha256_16:" + nm] = hashlib.sha256(v).digest()[:16]
    for an, bn in itertools.product(names, repeat=2):
        a, b = parts[an], parts[bn]
        if not a or not b:
            continue
        cands["hmac:%s,%s" % (an, bn)] = hm(a, b)
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["md5:%s+%s" % (bn, an)] = hashlib.md5(b + a).digest()
    print("кандидатов: %d" % len(cands))
    hits = []
    for name, key in cands.items():
        k = rc4_ks(key, 48)
        if all(k[p] == ks[p] for p in ks):
            hits.append((name, key))
    print("совпадений по полному оракулу: %d" % len(hits))
    for name, key in hits:
        print("   %-46s ключ=%s" % (name, key.hex()))
    # частичные: только ks[2:6]
    weak = []
    for name, key in cands.items():
        k = rc4_ks(key, 6)
        if k[2:6] == bytes(ks[p] for p in range(2, 6)):
            weak.append((name, key))
    print("слабых (только ks[2:6]): %d" % len(weak))
    for name, key in weak[:20]:
        print("   %-46s ключ=%s" % (name, key.hex()))


if __name__ == "__main__":
    main()
