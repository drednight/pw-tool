#!/usr/bin/env python3
"""Ищем происхождение `resp`.

Структура ответа: 48 hex-символов = 24 байта
    [16 байт — меняются от сессии к сессии][8 байт — постоянны для аккаунта]

Гипотеза: первые 16 байт выводятся из 8-байтного случайного числа,
которое сервер присылает в приветствии (`01 3c 10 <16 байт> ...`).
В приветствии 16 байт = [8 байт — константа сервера][8 байт — случайные].
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402

IDENT = b"153909633"


def load(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        return {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    segs, _ = collect_pcap(path)
    return {k: reassemble_pcap(v)[1] for k, v in segs.items()}


def hellos(path):
    """-> [(conn, srand, random8, serverconst8)] для серверных потоков."""
    bd = load(path)
    out = []
    for k in sorted(bd):
        if k[1] != 29000:
            continue
        buf = bd[k]
        i = buf.find(b"\x01\x3c\x10")
        if i < 0:
            continue
        body = buf[i + 3:]
        if len(body) < 17 or body[0] != 0x10:
            continue
        const8 = body[1:9]
        rand8 = body[9:17]
        j = buf.find(b"\x02\x12\x10")
        srand = buf[j + 3:j + 19] if j >= 0 else b""
        out.append((k, srand, const8, rand8))
    return out


def logins(path):
    """-> [(conn, resp_ascii, srand_server)]"""
    bd = load(path)
    out = []
    for k in sorted(bd):
        if k[3] != 29000 or k[1] == 29000:
            continue
        buf = bd[k]
        if len(buf) < 13 or buf[0:2] != b"\x03\x41":
            continue
        l_id = buf[2]
        ident = buf[3:3 + l_id]
        l_r = buf[3 + l_id]
        resp = buf[4 + l_id:4 + l_id + l_r]
        srv = bd.get((k[2], 29000, k[0], k[1]), b"")
        j = srv.find(b"\x02\x12\x10")
        srand = srv[j + 3:j + 19] if j >= 0 else b""
        out.append((k, ident, resp, srand))
    return out


def md5(x):
    return hashlib.md5(x).digest()


def hm(k, m):
    return hmac.new(k, m, hashlib.md5).digest()


def main():
    for path, label in (("examples/capture1.pcapng", "S1 capture1"),
                        ("examples/session/capture_1795785005.pcap", "S2 reference")):
        print("=" * 74)
        print(label)
        print("=" * 74)
        hs = hellos(path)
        ls = logins(path)
        print(" приветствия сервера:")
        for k, srand, c8, r8 in hs:
            print("   %s:%d -> %s:%d  srand=%s const8=%s rand8=%s"
                  % (k[0], k[1], k[2], k[3], srand.hex(), c8.hex(), r8.hex()))
        print(" логины клиента:")
        for k, ident, resp, srand in ls:
            print("   %s:%d -> %s:%d  ident=%r resp=%r" % (k[0], k[1], k[2], k[3], ident, resp))
        if not ls:
            continue
        _k, ident, resp, srand = ls[0]
        head = bytes.fromhex(resp.decode())
        print(" target head (16) = %s" % head[:16].hex())
        print(" target tail (8)  = %s" % resp.decode()[32:])

        # перебираем: head = f(rand8, ...) для всех rand8 этого сервера
        cands = []
        for k2, srand2, c8, r8 in hs:
            atoms = {"rand8": r8, "const8": c8, "srand": srand2, "ident": ident,
                     "hello16": c8 + r8, "token": b"30000263f56a71582569bb6cfe69bb6d0ez"}
            for a, b in itertools.product(atoms, repeat=2):
                for fn, f in (("md5(a+b)", lambda x, y: md5(x + y)),
                              ("md5(b+a)", lambda x, y: md5(y + x)),
                              ("hmac(a,b)", lambda x, y: hm(x, y)),
                              ("hmac(b,a)", lambda x, y: hm(y, x))):
                    if f(atoms[a], atoms[b])[:16] == head:
                        cands.append((k2[2], k2[3], fn, a, b))
            for a in atoms:
                if md5(atoms[a])[:16] == head:
                    cands.append((k2[2], k2[3], "md5(a)", a, None))
        print(" совпадения head:")
        for c in cands:
            print("   %s" % (c,))
        if not cands:
            print("   нет")

        # tail
        tail = bytes.fromhex(resp.decode()[32:])
        tcands = []
        for k2, srand2, c8, r8 in hs:
            atoms = {"rand8": r8, "const8": c8, "srand": srand2, "ident": ident,
                     "hello16": c8 + r8}
            for a, b in itertools.product(atoms, repeat=2):
                for fn, f in (("md5(a+b)", lambda x, y: md5(x + y)),
                              ("md5(b+a)", lambda x, y: md5(y + x)),
                              ("hmac(a,b)", lambda x, y: hm(x, y)),
                              ("hmac(b,a)", lambda x, y: hm(y, x))):
                    v = f(atoms[a], atoms[b])
                    if v[:8] == tail or v[8:16] == tail:
                        tcands.append((k2[2], k2[3], fn, a, b))
        print(" совпадения tail:")
        for c in tcands:
            print("   %s" % (c,))
        if not tcands:
            print("   нет")


if __name__ == "__main__":
    main()
