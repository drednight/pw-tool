#!/usr/bin/env python3
"""Ключ игрового (токенного) режима = key_c классической сессии.

Факты:
  * keysterm потоков 60555->.102 (классический вход на игровой сервер) и всех
    токенных соединений совпадает (проверено по ct[0:3] и общему прогону ct);
  * значит key = HMAC-MD5(ident, resp||srand) — как в классическом режиме;
  * srand виден открыто в записи: 46 9b 19 07 71 da 70 27 21 de 18 a0 ed 0a 8b ce 25 47
  * ident = 000000001 (тот же аккаунт: ASCII-токен в hello совпадает с эталоном).

Проверяем: подходит ли resp из эталонной (27.11) сессии, и какие ещё
производные дают нужный keystream.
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
SRAND_NEW = bytes.fromhex("469b190771da702721de18a0ed0a8bce2547")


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


def oracle():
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
            v = ca[p] ^ WID_A[p - s]
            assert v == cb[p] ^ WID_B[p - s], p
            ORACLE[p] = v
    return ca, cb


def classic_session(path):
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
        i = srv.find(b"\x02\x12\x10")
        if i < 0 or len(srv) < i + 19:
            continue
        srand = srv[i + 3:i + 19]
        key_c = hm(ident, resp + srand)
        # зашифрованная часть клиента начинается со ВТОРОГО сообщения
        chunks, _buf, _ = reassemble(segs[(a, ap, b, bp)])
        enc = b"".join(c for _, c in chunks[1:])
        c2s = bytes(c ^ k for c, k in zip(enc, rc4_ks(key_c, len(enc))))
        crand = c2s[3:19]
        key_s = hm(ident, resp + crand)
        out.append({"ident": ident, "resp": resp, "srand": srand, "crand": crand,
                    "key_c": key_c, "key_s": key_s, "conn": (a, ap, b, bp)})
    return out


def check(name, key):
    k = rc4_ks(key, MAXP)
    ok = all(k[p] == v for p, v in ORACLE.items())
    if ok:
        print("   *** СОВПАЛО: %s ключ=%s" % (name, key.hex()))
        return True
    return False


def main():
    ca, cb = oracle()
    print("о��акул: " + " ".join("ks[%d]=%02x" % (p, ORACLE[p]) for p in sorted(ORACLE)))
    sess = classic_session(REF_PCAP)
    for m in sess:
        print("\nэталонная сессия %s:%d" % (m["conn"][0], m["conn"][1]))
        print("   ident=%s resp=%s" % (m["ident"].decode(), m["resp"].hex()))
        print("   srand=%s crand=%s" % (m["srand"].hex(), m["crand"].hex()))
        print("   key_c=%s key_s=%s" % (m["key_c"].hex(), m["key_s"].hex()))
        parts = {
            "ident": m["ident"], "resp": m["resp"], "srand_ref": m["srand"],
            "crand_ref": m["crand"], "key_c_ref": m["key_c"], "key_s_ref": m["key_s"],
            "srand_new": SRAND_NEW,
            "tok": b"#30000263f56a71582569bb6cfe69bb6d0ez",
            "magic": bytes.fromhex("092c7981"),
        }
        names = list(parts)
        found = False
        for an, bn in itertools.product(names, repeat=2):
            a, b = parts[an], parts[bn]
            found |= check("hmac(%s,%s)" % (an, bn), hm(a, b))
            found |= check("md5(%s+%s)" % (an, bn), hashlib.md5(a + b).digest())
            found |= check("md5(%s+%s)" % (bn, an), hashlib.md5(b + a).digest())
        for nm, v in parts.items():
            found |= check("raw:" + nm, v)
            found |= check("md5:" + nm, hashlib.md5(v).digest())
            found |= check("sha1:" + nm, hashlib.sha1(v).digest())
        print("   найдено: %s" % found)


if __name__ == "__main__":
    main()
