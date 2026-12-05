#!/usr/bin/env python3
"""Фокусный поиск постоянного хвоста `resp` (8 байт = 16 hex).

Хвост `16a8fa3a37363830` одинаков в S1 и S2, значит зависит только от
аккаунта (или вообще константен прошивки). Проверяем, не является ли он
хвостом (последними 8 байтами) какого-нибудь хэша от известных атомов.

Ранее (tools/resp_formula.py) проверены только ПЕРВЫЕ 8 байт хэшей.
"""
import hashlib
import hmac
import itertools

TAIL = bytes.fromhex("16a8fa3a37363830")

TOKEN = b"#30000263f56a71582569bb6cfe69bb6d0ez"
IDENT = b"000000001"

# Атомы, общие для обеих сессий.
COMMON = {
    "ident": IDENT,
    "ident0": IDENT + b"\x00",
    "token": TOKEN,
    "token0": TOKEN + b"\x00",
    "token_nohash": TOKEN[1:],
    "role": bytes.fromhex("092c7981"),
    "magic": bytes.fromhex("092c7981"),
    "empty": b"",
    "zero": b"\x00" * 16,
    "tail": TAIL,
    "tailhex": TAIL.hex().encode(),
}

# Специфичные для сессии: challenge (8 байт из приветствия).
PER_SES = {
    "S1": {"chal": bytes.fromhex("87bafc762cae72a7"),
           "chalhex": b"87bafc762cae72a7"},
    "S2": {"chal": bytes.fromhex("ad3a83a094c1348c"),
           "chalhex": b"ad3a83a094c1348c"},
}

HASHES = {
    "md5": lambda b: hashlib.md5(b).digest(),
    "sha1": lambda b: hashlib.sha1(b).digest(),
    "sha256": lambda b: hashlib.sha256(b).digest(),
    "sha512": lambda b: hashlib.sha512(b).digest(),
}


def atoms(sess):
    d = dict(COMMON)
    d.update(PER_SES[sess])
    return d


def main():
    hits = []
    for sess in ("S1", "S2"):
        A = atoms(sess)
        names = list(A)
        for n1, n2, n3 in itertools.product(names, repeat=3):
            if len({n1, n2, n3}) < 2:
                continue
            msg = A[n1] + A[n2] + A[n3]
            for hn, hf in HASHES.items():
                d = hf(msg)
                if d[-8:] == TAIL:
                    hits.append((sess, "hash", hn, (n1, n2, n3), "tail"))
                if d[8:16] == TAIL:
                    hits.append((sess, "hash", hn, (n1, n2, n3), "mid"))
            for hn in HASHES:
                for kn, mn in ((n1, n2), (n2, n1), (n1, n3), (n3, n1), (n2, n3), (n3, n2)):
                    if kn == mn:
                        continue
                    d = hmac.new(A[kn], A[mn], getattr(hashlib, hn)).digest()
                    if d[-8:] == TAIL:
                        hits.append((sess, "hmac", hn, (kn, mn), "tail"))
                    if d[8:16] == TAIL:
                        hits.append((sess, "hmac", hn, (kn, mn), "mid"))
    print("совпадений по хвосту: %d" % len(hits))
    for h in hits[:40]:
        print("  ", h)

    # Простое: хвост = последние 8 байт MD5 от одиночного атома.
    print("\nодиночные атомы (хвост = последние 8 байт):")
    for sess in ("S1", "S2"):
        A = atoms(sess)
        for n, v in A.items():
            for hn, hf in HASHES.items():
                d = hf(v)
                if d[-8:] == TAIL:
                    print("   ", sess, hn, n, "tail")
                if d[8:16] == TAIL:
                    print("   ", sess, hn, n, "mid")


if __name__ == "__main__":
    main()
