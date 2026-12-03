#!/usr/bin/env python3
"""Поиск ключа RC4 токенного режима по оракулу keystream.

Факты (проверены tools/struct_dump.py и этим скриптом):
  * клиентский шифротекст токенного соединения начинается с��разу после
    49-байтового пакета 0x451; первые 16 байт одинаковы у всех 8 соединений
    одной WID-группы;
  * шифротексты двух групп (WID 0013ced1 и 7b60e130) совпадают всюду,
    кроме позиций WID -> keystream ОДИН И ТОТ ЖЕ для всего захвата;
  * plaintext содержит WID на позициях 2..5, 12..15, 44..47 (относительно
    начала шифротекста) -> 12 байт keystream известны точно.

Оракул: ks[2:6], ks[12:16], ks[44:48].
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
# участки plaintext, где лежит WID (смещение -> известные байты keystream)
WID_SPANS = [(2, 6), (12, 16), (44, 48)]
ORACLE_POS = [p for s, e in WID_SPANS for p in range(s, e)]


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


def hmac_md5(key, msg):
    return hmac.new(key, msg, hashlib.md5).digest()


def build_oracle(path):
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
        conns.append(((a, ap, b, bp), cli, bd.get((b, bp, a, ap), b"")))
    ct_a = None
    ct_b = None
    for conn, cli, srv in conns:
        if cli[3:7] == WID_A and ct_a is None:
            ct_a = cli[49:]
        if cli[3:7] == WID_B and ct_b is None:
            ct_b = cli[49:]
    ks = {}
    for s, e in WID_SPANS:
        for pos in range(s, e):
            ks[pos] = ct_a[pos] ^ WID_A[pos - s]
            assert ks[pos] == ct_b[pos] ^ WID_B[pos - s], "позиция %d не сошлась" % pos
    # ASCII-токен из hello
    hello = conns[0][2]
    idx = hello.find(b"#")
    ascii_tok = hello[idx:].split(b"\x00")[0]
    return ks, ct_a, ct_b, ascii_tok, conns, bd


def main():
    path = sys.argv[1]
    ks, ct_a, ct_b, ascii_tok, conns, bd = build_oracle(path)
    print("ASCII-токен: %r" % ascii_tok)
    print("keystream по оракулу:")
    for p in ORACLE_POS:
        print("   ks[%d] = %02x" % (p, ks[p]))
    oracle = bytes(ks[p] for p in ORACLE_POS)

    # --- классические соединения той же записи (ключи оттуда)
    classic = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 13 or cli[0] != 0x03:
            continue
        l1 = cli[12]
        if 13 + l1 > len(cli) or l1 == 0:
            continue
        ident = cli[3:12]
        resp = cli[13:13 + l1]
        srv = bd.get((b, bp, a, ap), b"")
        if len(srv) < 19:
            continue
        srand = srv[3:19]
        key_c = hmac_md5(ident, resp + srand)
        chunks, cbuf, _ = reassemble([(0, 0, cli[13 + l1:], 0)])
        # расшифровать клиентский поток и вытащить crand
        c2s = bytes(c ^ k for c, k in zip(cli[13 + l1:], rc4_ks(key_c, len(cli) - 13 - l1)))
        if len(c2s) < 19:
            continue
        crand = c2s[3:19]
        key_s = hmac_md5(ident, resp + crand)
        classic.append({"conn": (a, ap, b, bp), "ident": ident, "resp": resp,
                        "srand": srand, "crand": crand, "key_c": key_c, "key_s": key_s})
    print("\nклассических соединений с рукопожатием: %d" % len(classic))
    for c in classic:
        print("   %s:%d ident=%s key_c=%s key_s=%s" % (
            c["conn"][0], c["conn"][1], c["ident"].decode("latin1"),
            c["key_c"].hex(), c["key_s"].hex()))

    # --- кандидаты
    tokhex = ascii_tok[1:-1] if ascii_tok.endswith(b"z") else ascii_tok[1:]
    try:
        tokbin = bytes.fromhex(tokhex.decode())
    except Exception:
        tokbin = b""
    parts = {
        "ascii": ascii_tok,
        "ascii_nohash": ascii_tok.lstrip(b"#"),
        "ascii_noz": ascii_tok.rstrip(b"z"),
        "tokhex": tokhex,
        "tokbin": tokbin,
        "tokbin_noz": tokbin[:-1] if tokbin else b"",
        "widA": WID_A,
        "widB": WID_B,
    }
    for c in classic:
        for k, v in c.items():
            if isinstance(v, bytes):
                parts["cls_%s_%s" % (c["conn"][1], k)] = v
    names = [n for n in parts if parts[n]]
    cands = {}
    for nm in names:
        v = parts[nm]
        cands["raw:" + nm] = v
        cands["md5:" + nm] = hashlib.md5(v).digest()
        cands["sha1:" + nm] = hashlib.sha1(v).digest()
        cands["sha256:" + nm] = hashlib.sha256(v).digest()[:16]
        cands["sha512:" + nm] = hashlib.sha512(v).digest()[:16]
    for an, bn in itertools.product(names, repeat=2):
        a, b = parts[an], parts[bn]
        cands["hmac:%s,%s" % (an, bn)] = hmac_md5(a, b)
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["md5:%s+%s" % (bn, an)] = hashlib.md5(b + a).digest()
    # подстановки WID в ASCII-токен (группа A/B)
    for nm in ("ascii", "ascii_noz", "tokbin"):
        v = parts.get(nm) or b""
        for wn, wv in (("A", WID_A), ("B", WID_B)):
            vv = v.replace(wv, b"\x00" * 4)
            if vv != v:
                cands["raw:%s_%s" % (nm, wn)] = vv
                cands["md5:%s_%s" % (nm, wn)] = hashlib.md5(vv).digest()
    print("кандидатов: %d" % len(cands))
    hits = []
    for name, key in cands.items():
        k = rc4_ks(key, 48)
        if all(k[p] == ks[p] for p in ORACLE_POS):
            hits.append((name, key))
    print("совпадений по оракулу: %d" % len(hits))
    for name, key in hits:
        print("   %-44s ключ=%s" % (name, key.hex()))


if __name__ == "__main__":
    main()
