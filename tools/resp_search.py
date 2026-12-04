#!/usr/bin/env python3
"""Совместный (по двум сессиям) поиск формулы для resp.

resp = 48 hex-символов = 24 байта:
    [16 байт — меняются от сессии к сессии][8 байт — постоянны для аккаунта]
    постоянный хвост: 16a8fa3a37363830

Хипотеза, которую проверяем: и хвост, и «голова» выводятся из известных
величин (ident, srand, crand, приветствие сервера, ASCII-токен, ...).
Формула должна подходить к ОБЕИМ сессиям сразу.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402

IDENT = b"000000001"
TOKEN = b"30000263f56a71582569bb6cfe69bb6d0ez"
TOKEN_HEX = bytes.fromhex("30000263f56a71582569bb6cfe69bb6d0e")


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(b ^ s[si + sj & 0xFF])
    return bytes(out)


def grab(path, key_c_hex):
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
        srand = srv[i + 3:i + 19]
        enc = cli[2 + cli[1]:]
        dec = rc4(bytes.fromhex(key_c_hex), enc)
        j = dec.find(b"\x02\x12\x10")
        crand = dec[j + 3:j + 19]
        hello = srv[:62]
        return {"resp": cli[13:13 + cli[12]].decode(), "srand": srand, "crand": crand,
                "hello": hello, "hello8": hello[11:19], "srv": srv, "cli": cli}
    return None


def md5(x):
    return hashlib.md5(x).digest()


def hm(k, m):
    return hmac.new(k, m, hashlib.md5).digest()


def main():
    S1 = grab("examples/capture1.pcapng", "6c765cb7481213d677aeefddad1ab8ae")
    S2 = grab("examples/session/capture_1795785005.pcap", "b23cf8bfb3929930a81b4d87ed36418c")
    sessions = [("S1", S1), ("S2", S2)]
    tail = bytes.fromhex(S1["resp"][32:])
    heads = [bytes.fromhex(S["resp"][:32]) for _, S in sessions]

    def atoms(S):
        return {
            "ident": IDENT,
            "srand": S["srand"],
            "crand": S["crand"],
            "hello8": S["hello8"],
            "hello": S["hello"],
            "token": TOKEN,
            "token_hex": TOKEN_HEX,
            "tail": tail,
            "empty": b"",
            "identhex": IDENT.hex().encode(),
        }

    A = [atoms(S) for _, S in sessions]
    names = sorted(A[0])

    print("### хвост 8 байт")
    hits = []
    for a, b in itertools.product(names, repeat=2):
        for fn in ("md5", "hmac_a_b", "hmac_b_a", "sha1", "md5hex"):
            ok = True
            for k in range(len(sessions)):
                x, y = A[k][a], A[k][b]
                if fn == "md5":
                    v = md5(x + y)
                elif fn == "sha1":
                    v = hashlib.sha1(x + y).digest()[:16]
                elif fn == "md5hex":
                    v = md5(x.hex().encode() + y.hex().encode())
                elif fn == "hmac_a_b":
                    v = hm(x, y)
                else:
                    v = hm(y, x)
                if v[:8] != tail and v[8:16] != tail:
                    ok = False
                    break
            if ok:
                hits.append((fn, a, b))
                print("  *** %s(%s,%s)" % (fn, a, b))
    if not hits:
        print("  не найдено (2 атома)")

    print("### голова 16 байт")
    hits = []
    for a, b in itertools.product(names, repeat=2):
        for fn in ("md5", "hmac_a_b", "hmac_b_a", "sha1", "md5hex"):
            ok = True
            for k in range(len(sessions)):
                x, y = A[k][a], A[k][b]
                if fn == "md5":
                    v = md5(x + y)
                elif fn == "sha1":
                    v = hashlib.sha1(x + y).digest()[:16]
                elif fn == "md5hex":
                    v = md5(x.hex().encode() + y.hex().encode())
                elif fn == "hmac_a_b":
                    v = hm(x, y)
                else:
                    v = hm(y, x)
                if v[:16] != heads[k]:
                    ok = False
                    break
            if ok:
                hits.append((fn, a, b))
                print("  *** %s(%s,%s)" % (fn, a, b))
    if not hits:
        print("  не найдено (2 атома)")

    print("### голова: три атома (md5/hmac)")
    core = ["ident", "srand", "crand", "hello8", "token", "tail"]
    hits = []
    for a, b, c in itertools.product(core, repeat=3):
        for fn in ("md5", "hmac_a_b"):
            ok = True
            for k in range(len(sessions)):
                x, y, z = A[k][a], A[k][b], A[k][c]
                v = md5(x + y + z) if fn == "md5" else hm(x, y + z)
                if v[:16] != heads[k]:
                    ok = False
                    break
            if ok:
                hits.append((fn, a, b, c))
                print("  *** %s(%s,%s,%s)" % (fn, a, b, c))
    if not hits:
        print("  не найдено (3 атома)")


if __name__ == "__main__":
    main()
