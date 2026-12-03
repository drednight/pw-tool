#!/usr/bin/env python3
"""Ищем ключ внутри пакета type 71 классического соединения 60555->.102.

Тело type 71: srv[22:100] (78 байт). Проверяем:
  * RC4(окно) против оракула;
  * HMAC-MD5(ident, окно||srand) против оракула;
  * HMAC-MD5(ident, resp_эталон||окно);
  * MD5(окно).
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
REF_PCAP = "/home/user/pw-tool/examples/session/capture_1795785005.pcap"
ORACLE = {}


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


def build_oracle(path):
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
            ORACLE[p] = ca[p] ^ WID_A[p - s]


def ref_session():
    segs, _ = collect(REF_PCAP)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 13 or cli[0] != 0x03:
            continue
        l1 = cli[12]
        ident = cli[3:12]
        resp = cli[13:13 + l1]
        srv = bd.get((b, bp, a, ap), b"")
        i = srv.find(b"\x02\x12\x10")
        srand = srv[i + 3:i + 19]
        return ident, resp, srand


def main():
    path = sys.argv[1]
    build_oracle(path)
    ident, resp, srand_ref = ref_session()
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    srv = bd[("92.38.244.102", 29000, "192.168.0.19", 60555)]
    srand = srv[3:19]
    body = srv[22:100]
    print("srand(запись) = %s" % srand.hex())
    print("type71 = %s" % body.hex(" "))
    hits = []

    def test(name, key):
        k = rc4_ks(key, 52)
        if all(k[p] == v for p, v in ORACLE.items()):
            hits.append((name, key))
            print("   *** СОВПАЛО %s ключ=%s" % (name, key.hex()))

    for i in range(len(body) - 15):
        w16 = body[i:i + 16]
        test("rc4:t71[%d:%d]" % (i, i + 16), w16)
        test("md5:t71[%d:%d]" % (i, i + 16), hashlib.md5(w16).digest())
        test("hmac(ident,t71[%d:%d]||srand)" % (i, i + 16), hm(ident, w16 + srand))
        test("hmac(ident,resp||t71[%d:%d])" % (i, i + 16), hm(ident, resp + w16))
        test("hmac(ident,t71[%d:%d]||srand_ref)" % (i, i + 16), hm(ident, w16 + srand_ref))
    for i in range(len(body) - 47):
        w48 = body[i:i + 48]
        test("hmac(ident,t71[%d:%d]||srand)" % (i, i + 48), hm(ident, w48 + srand))
        test("hmac(ident,resp||t71[%d:%d])" % (i, i + 48), hm(ident, resp + w48))
        test("rc4:t71[%d:%d]" % (i, i + 48), w48)
        try:
            h = bytes.fromhex(w48.decode())
            test("hmac(ident,hex(t71[%d:%d])||srand)" % (i, i + 48), hm(ident, h + srand))
            test("hmac(ident,resp||hex(t71[%d:%d]))" % (i, i + 48), hm(ident, resp + h))
        except Exception:
            pass
    print("итого совпадений: %d" % len(hits))


if __name__ == "__main__":
    main()
