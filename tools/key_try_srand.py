#!/usr/bin/env python3
"""Проверка: key_c = HMAC-MD5(ident, resp||srand) для ТЕКУЩЕЙ записи.

Факты, установленные ранее:
  * текущая запись — тот же аккаунт, что эталон (ASCII-токен в hello совпадает),
    значит ident = b"153909633";
  * текущий classic-сервер в открытом виде шлёт `02 12 10 <16 байт>` —
    это тот самый srand, который в эталоне берётся как srv[65:81];
  * клиентский keystream общий для всех 17 соединений;
    oracle: ks[0:6]=ad ce f3 63 eb 9a, ks[12:16]=5b 58 ae 76,
            ks[44:48]=19 c5 e0 25, ks[48:52]=69 3e 95 c0.
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
REF = "/home/user/pw-tool/examples/session/capture_1795785005.pcap"

ORACLE = {
    0: 0xAD, 1: 0xCE, 2: 0xF3, 3: 0x63, 4: 0xEB, 5: 0x9A,
    12: 0x5B, 13: 0x58, 14: 0xAE, 15: 0x76,
    44: 0x19, 45: 0xC5, 46: 0xE0, 47: 0x25,
    48: 0x69, 49: 0x3E, 50: 0x95, 51: 0xC0,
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


def streams(path):
    segs, _ = collect(path)
    out = {}
    for k, ss in segs.items():
        out[k] = reassemble(ss)[1]
    return out


def ref_session():
    bd = streams(REF)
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
        if i < 0:
            continue
        srand = srv[i + 3:i + 19]
        return ident, resp, srand, cli, srv, i
    return None


def main():
    r = ref_session()
    if not r:
        print("эталон не разобран")
        return
    ident, resp, srand_ref, ref_cli, ref_srv, off = r
    print("эталон: ident=%r resp(%d)=%s" % (ident, len(resp), resp[:64].hex()))
    print("        srand=%s (по смещению %d в серверном потоке)" % (srand_ref.hex(), off))
    print("        ref cli[0:70]=%s" % ref_cli[:70].hex(" "))

    bd = streams(P)
    # текущий classic-сервер: ищем `02 12 10`
    cur_srv = None
    for (a, ap, b, bp), buf in bd.items():
        if ap == 29000 and bp != 29000:
            if buf[:3] == b"\x02\x12\x10":
                cur_srv = buf
    if cur_srv is None:
        print("текущий classic-сервер не найден")
        return
    i = cur_srv.find(b"\x02\x12\x10")
    print("\nтекущий classic сервер: `02 12 10` по смещению %d, далее %s"
          % (i, cur_srv[i:i + 24].hex(" ")))
    srand_cur = cur_srv[i + 3:i + 19]
    srand_cur18 = cur_srv[i + 2:i + 20]
    print("  srand16 = %s" % srand_cur.hex())
    print("  srand18 = %s" % srand_cur18.hex())

    resps = {
        "resp_эталон": resp,
        "resp_ascii44": resp[:44],
        "resp_эталон+00": resp + b"\x00",
    }
    srands = {
        "srand_cur16": srand_cur,
        "srand_cur18": srand_cur18,
        "srand_ref": srand_ref,
    }
    idents = {
        "ident": ident,
        "ident_ascii": ident,
    }
    found = False
    for iname, idv in idents.items():
        for rname, rv in resps.items():
            for sname, sv in srands.items():
                for oname, msg in (("resp+srand", rv + sv), ("srand+resp", sv + rv)):
                    key = hm(idv, msg)
                    k = rc4_ks(key, MAXP)
                    ok = all(k[p] == v for p, v in ORACLE.items())
                    if ok:
                        print("*** СОВПАЛО: hmac(%s, %s[%s]) key=%s"
                              % (iname, rname, oname, key.hex()))
                        found = True
    if not found:
        print("совпадений нет")
        # показать, что даёт эталонная формула для контроля
        key = hm(ident, resp + srand_ref)
        k = rc4_ks(key, MAXP)
        print("контроль (эталон): key=%s ks[0:6]=%s (ожидалось %s)"
              % (key.hex(), k[:6].hex(), bytes(ORACLE[p] for p in range(6)).hex()))


if __name__ == "__main__":
    main()
