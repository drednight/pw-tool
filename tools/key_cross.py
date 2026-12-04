#!/usr/bin/env python3
"""Перекрёстная проверка формулы key_c = HMAC(ident, resp||srand).

Все известные resp (две сессии) × все известные srand × порядок.
Оракул — keystream клиента текущей записи.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402

ORACLE = {
    0: 0xAD, 1: 0xCE, 2: 0xF3, 3: 0x63, 4: 0xEB, 5: 0x9A,
    12: 0x5B, 13: 0x58, 14: 0xAE, 15: 0x76,
    44: 0x19, 45: 0xC5, 46: 0xE0, 47: 0x25,
    48: 0x69, 49: 0x3E, 50: 0x95, 51: 0xC0,
}
MAXP = 52
IDENT = b"000000001"
TAIL = "16a8fa3a37363830"
SRAND_CUR = bytes.fromhex("469b190771da702721de18a0ed0a8bce")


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


def check(key):
    k = rc4_ks(key, MAXP)
    return all(k[p] == v for p, v in ORACLE.items())


def get_resp(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        bd = {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    else:
        segs, _ = collect_pcap(path)
        bd = {k: reassemble_pcap(v)[1] for k, v in segs.items()}
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 13 or cli[0] != 0x03:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        i = srv.find(b"\x02\x12\x10")
        return cli[13:13 + cli[12]], srv[i + 3:i + 19]
    return None, None


def main():
    r1, s1 = get_resp("examples/capture1.pcapng")
    r2, s2 = get_resp("examples/session/capture_1795785005.pcap")
    resps = {
        "resp1": r1, "resp2": r2,
        "resp1_head": r1[:32], "resp2_head": r2[:32],
        "tail": TAIL.encode(),
        "resp1+tail": r1 + TAIL.encode(),
        "resp2+tail": r2 + TAIL.encode(),
        "head1+tail": r1[:32] + TAIL.encode(),
        "head2+tail": r2[:32] + TAIL.encode(),
    }
    srands = {"srand_cur": SRAND_CUR, "srand1": s1, "srand2": s2,
              "srand_cur_hex": SRAND_CUR.hex().encode()}
    idents = {"ident": IDENT, "ident_hex": IDENT.hex().encode()}
    found = []
    n = 0
    for (rn, rv), (sn, sv), (inm, iv), order in itertools.product(
            resps.items(), srands.items(), idents.items(), ("rs", "sr")):
        msg = rv + sv if order == "rs" else sv + rv
        key = hmac.new(iv, msg, hashlib.md5).digest()
        n += 1
        if check(key):
            print("*** СОВПАЛО: hmac(%s, %s[%s%s]) = %s"
                  % (inm, rn, sn, order, key.hex()))
            found.append((inm, rn, sn, order, key))
        # вариант с md5 вместо hmac
        key2 = hashlib.md5(iv + msg).digest()
        n += 1
        if check(key2):
            print("*** СОВПАЛО: md5(%s+%s[%s%s]) = %s" % (inm, rn, sn, order, key2.hex()))
            found.append((inm, rn, sn, order, key2))
    print("проверено %d кандидатов, совпадений %d" % (n, len(found)))


if __name__ == "__main__":
    main()
