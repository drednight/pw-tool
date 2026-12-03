#!/usr/bin/env python3
"""Поиск формулы `resp` по двум эталонным сессиям S1/S2.

Известно:
  S1 resp=351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830
             challenge(8)=87bafc762cae72a7  srand=6d18569c91080d029391f40066e4f4ce
             crand=b002ce4f8e3be8f500ff905fdc57fff2
  S2 resp=99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830
             challenge(8)=ad3a83a094c1348c  srand=db6f5b84c67442cf5414f2ffc13a9bc5
             crand=45225e23985d5490a76ab50a9e9c2106
  ident=153909633 (совпадает в обеих)

Структура: 24 байта = [16 меняющихся][8 постоянных].
"""
import hashlib
import hmac
import itertools

S = [
    {
        "name": "S1",
        "resp": "351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830",
        "chal": "87bafc762cae72a7",
        "srand": "6d18569c91080d029391f40066e4f4ce",
        "crand": "b002ce4f8e3be8f500ff905fdc57fff2",
        "srvid": "2d0000c0",
        "greet": "013c102d0000c000000000" + "87bafc762cae72a7"
                 + "000108080023" + "233330303032363366353661373135383235363962623663666536396262363430657a0000",
    },
    {
        "name": "S2",
        "resp": "99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830",
        "chal": "ad3a83a094c1348c",
        "srand": "db6f5b84c67442cf5414f2ffc13a9bc5",
        "crand": "45225e23985d5490a76ab50a9e9c2106",
        "srvid": "330000c0",
        "greet": "013c10330000c000000000" + "ad3a83a094c1348c"
                 + "000108080023" + "233330303032363366353661373135383235363962623663666536396262363430657a0000",
    },
]

TOKEN = b"#30000263f56a71582569bb6cfe69bb6d0ez"
IDENT = b"153909633"


def atoms(s):
    d = {}
    d["ident"] = IDENT
    d["ident0"] = IDENT + b"\x00"
    d["chal"] = bytes.fromhex(s["chal"])
    d["chalhex"] = s["chal"].encode()
    d["srand"] = bytes.fromhex(s["srand"])
    d["srandhex"] = s["srand"].encode()
    d["crand"] = bytes.fromhex(s["crand"])
    d["crandhex"] = s["crand"].encode()
    d["greet"] = bytes.fromhex(s["greet"])
    d["greetmid"] = bytes.fromhex(s["greet"])[11:19]
    d["token"] = TOKEN
    d["token0"] = TOKEN + b"\x00"
    d["srvid"] = bytes.fromhex(s["srvid"])
    d["role"] = bytes.fromhex("092c7981")
    d["empty"] = b""
    return d


HASHES = {
    "md5": lambda b: hashlib.md5(b).digest(),
    "sha1": lambda b: hashlib.sha1(b).digest(),
    "sha256": lambda b: hashlib.sha256(b).digest(),
}


def hmacs(key, msg, algo="md5"):
    return hmac.new(key, msg, getattr(hashlib, algo)).digest()


def main():
    heads = [bytes.fromhex(s["resp"][:32]) for s in S]
    tails = [bytes.fromhex(s["resp"][32:]) for s in S]

    print("=== поиск головы (16 байт, меняется) ===")
    found = []
    for s in S:
        A = atoms(s)
        names = list(A)
        for n1, n2, n3 in itertools.product(names, repeat=3):
            if len({n1, n2, n3}) < 2:
                continue
            msg = A[n1] + A[n2] + A[n3]
            for hn, hf in HASHES.items():
                d = hf(msg)
                if d[:16] == heads[0]:
                    found.append((s["name"], "hash", hn, (n1, n2, n3)))
            for hn in HASHES:
                for kn, mn in ((n1, n2), (n2, n1), (n1, n3), (n3, n1), (n2, n3), (n3, n2)):
                    if kn == mn:
                        continue
                    d = hmacs(A[kn], A[mn], hn)
                    if d[:16] == heads[0]:
                        found.append((s["name"], "hmac", hn, (kn, mn)))
    for f in found:
        print("  ", f)
    if not found:
        print("   нет (S1)")

    print("\n=== проверка на S2 для найденных ===")
    for f in found:
        s = [x for x in S if x["name"] == f[0]][0]
        A = atoms(s)
        if f[1] == "hash":
            msg = A[f[3][0]] + A[f[3][1]] + A[f[3][2]]
            d = HASHES[f[2]](msg)
        else:
            kn, mn = f[3]
            d = hmacs(A[kn], A[mn], f[2])
        print("  ", f, "-> S2 match:", d[:16] == heads[1])

    print("\n=== поиск хвоста (8 байт, постоянный) ===")
    tfound = []
    for s in S:
        A = atoms(s)
        names = list(A)
        for n1, n2 in itertools.product(names, repeat=2):
            msg = A[n1] + A[n2]
            for hn, hf in HASHES.items():
                d = hf(msg)
                if d[:8] == tails[0]:
                    tfound.append((s["name"], "hash", hn, (n1, n2)))
            for hn in HASHES:
                for kn, mn in ((n1, n2), (n2, n1)):
                    if kn == mn:
                        continue
                    d = hmacs(A[kn], A[mn], hn)
                    if d[:8] == tails[0]:
                        tfound.append((s["name"], "hmac", hn, (kn, mn)))
    for f in tfound:
        print("  ", f)
    if not tfound:
        print("   нет (S1)")

    print("\n=== одиночные атомы ===")
    for s in S:
        A = atoms(s)
        for n, v in A.items():
            for hn, hf in HASHES.items():
                d = hf(v)
                if d[:8] == bytes.fromhex(s["resp"][32:]):
                    print("   tail:", s["name"], hn, n)
                if d[:16] == bytes.fromhex(s["resp"][:32]):
                    print("   head:", s["name"], hn, n)


if __name__ == "__main__":
    main()
