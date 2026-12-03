#!/usr/bin/env python3
"""Широкий перебор формулы `resp` с паролем из GameCenter.ini.

Проверяем и голову (16 байт, зависит от сессии), и хвост (8 байт, постоянен).
Формула должна совпасть на обеих сессиях.

Учётные данные из `GameCenter.ini` намеренно не хранятся в репозитории —
передаются через `PWTOOL_IDENT` и `PWTOOL_PASSWORD`.

    PWTOOL_IDENT=... PWTOOL_PASSWORD=... python3 tools/resp_pw3.py
"""
import hashlib
import hmac
import itertools
import os
import sys

IDENT = os.environ.get("PWTOOL_IDENT", "").encode()
PASSWORD = os.environ.get("PWTOOL_PASSWORD", "").encode()
SALT = b"#30000263f56a71582569bb6cfe69bb6d0ez"

if not (IDENT and PASSWORD):
    raise SystemExit(
        "задайте PWTOOL_IDENT и PWTOOL_PASSWORD (учётные данные из "
        "GameCenter.ini намеренно не хранятся в репозитории)"
    )

S = [
    {"name": "S1",
     "resp": "351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830",
     "chal": "87bafc762cae72a7", "srvid": "2d0000c0", "port": 61230,
     "ts": 1795776357},
    {"name": "S2",
     "resp": "99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830",
     "chal": "ad3a83a094c1348c", "srvid": "330000c0", "port": 55322,
     "ts": 1795785485},
]

DIGESTS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "blake2b": hashlib.blake2b,
    "blake2s": hashlib.blake2s,
}


def atoms(s):
    C = bytes.fromhex(s["chal"])
    CH = s["chal"].encode()
    greet = (bytes.fromhex("013c10") + bytes.fromhex(s["srvid"]) + b"\x00" * 4
             + C + bytes.fromhex("0001080800") + SALT + b"\x00\x00")
    d = {
        "P": PASSWORD,
        "P_up": PASSWORD.upper(),
        "P_u16": PASSWORD.decode().encode("utf-16-le"),
        "I": IDENT,
        "S": SALT,
        "C": C,
        "C_hex": CH,
        "C_hexup": CH.upper(),
        "C_pad16": C + b"\x00" * 8,
        "C_pad16b": b"\x00" * 8 + C,
        "C_dbl": C + C,
        "srvid": bytes.fromhex(s["srvid"]),
        "port": str(s["port"]).encode(),
        "ts": str(s["ts"]).encode(),
        "greet": greet,
        "greet19": greet[:19],
        "greet_rnd": greet[11:19],
        "greet_after": greet[19:27],
    }
    md = {
        "M_IP": hashlib.md5(IDENT + PASSWORD).digest(),
        "M_IP_hex": hashlib.md5(IDENT + PASSWORD).hexdigest().encode(),
        "M_P": hashlib.md5(PASSWORD).digest(),
        "M_P_hex": hashlib.md5(PASSWORD).hexdigest().encode(),
        "M_IPS": hashlib.md5(IDENT + PASSWORD + SALT).digest(),
        "M_SIP": hashlib.md5(SALT + IDENT + PASSWORD).digest(),
        "M_PS": hashlib.md5(PASSWORD + SALT).digest(),
        "M_SP": hashlib.md5(SALT + PASSWORD).digest(),
        "M_S": hashlib.md5(SALT).digest(),
        "M_IS": hashlib.md5(IDENT + SALT).digest(),
        "M_SI": hashlib.md5(SALT + IDENT).digest(),
        "M_MIP": hashlib.md5(hashlib.md5(IDENT + PASSWORD).digest()).digest(),
        "M_C": hashlib.md5(C).digest(),
        "M_C_hex": hashlib.md5(CH).digest(),
        "S1_IP": hashlib.sha1(IDENT + PASSWORD).digest(),
        "S1_IP_hex": hashlib.sha1(IDENT + PASSWORD).hexdigest().encode(),
    }
    d.update(md)
    return d


def main():
    heads = [bytes.fromhex(s["resp"][:32]) for s in S]
    tails = [bytes.fromhex(s["resp"][32:]) for s in S]
    A = [atoms(s) for s in S]
    names = list(A[0])
    print("атомов: %d, сессий: %d" % (len(names), len(S)))

    # ---------------- ГОЛОВА ----------------
    print("\n=== ГОЛОВА (16 байт): 1-3 атома, md5/sha*/blake2*, hmac ===")
    hit_head = []
    for si, want in enumerate(heads):
        found = []
        for n1, n2, n3 in itertools.product(names, repeat=3):
            if len({n1, n2, n3}) < 2:
                continue
            a, b, c = A[si][n1], A[si][n2], A[si][n3]
            for msg, tag in ((a + b + c, "abc"), (a + c + b, "acb"), (b + a + c, "bac"),
                             (b + c + a, "bca"), (c + a + b, "cab"), (c + b + a, "cba")):
                for dn, df in DIGESTS.items():
                    d = df(msg).digest()
                    if d[:16] == want:
                        found.append(("hash", dn, tag, (n1, n2, n3)))
            for kn, mn in ((a, b), (b, a), (a, c), (c, a), (b, c), (c, b)):
                if kn is mn:
                    continue
                for dn, df in DIGESTS.items():
                    if df is hashlib.md5 and len(kn) * 8 > 512:
                        continue
                    try:
                        d = hmac.new(kn, mn, df).digest()
                    except Exception:
                        continue
                    if d[:16] == want:
                        found.append(("hmac", dn, "", (n1, n2)))
        for f in found:
            print("  ХИТ", S[si]["name"], f)
            hit_head.append((si, f))
    if not hit_head:
        print("   нет")

    # ---------------- ХВОСТ ----------------
    print("\n=== ХВОСТ (8 байт): только постоянные атомы ===")
    const = [n for n in names if n not in
             ("C", "C_hex", "C_hexup", "C_pad16", "C_pad16b", "C_dbl", "srvid",
              "port", "ts", "greet", "greet19", "greet_rnd", "greet_after",
              "M_C", "M_C_hex")]
    hit_tail = []
    for n1, n2 in itertools.product(const, repeat=2):
        a, b = A[0][n1], A[0][n2]
        for msg, tag in ((a + b, "ab"), (b + a, "ba")):
            for dn, df in DIGESTS.items():
                d = df(msg).digest()
                for sl, v in (("[:8]", d[:8]), ("[8:16]", d[8:16]), ("[-8:]", d[-8:])):
                    if v == tails[0]:
                        print("  ХИТ hash %s(%s+%s)%s" % (dn, n1, n2, sl))
                        hit_tail.append(("hash", dn, n1, n2, sl))
        for kn, mn in ((a, b), (b, a)):
            for dn, df in DIGESTS.items():
                try:
                    d = hmac.new(kn, mn, df).digest()
                except Exception:
                    continue
                for sl, v in (("[:8]", d[:8]), ("[8:16]", d[8:16]), ("[-8:]", d[-8:])):
                    if v == tails[0]:
                        print("  ХИТ hmac %s(%s,%s)%s" % (dn, n1, n2, sl))
                        hit_tail.append(("hmac", dn, n1, n2, sl))
    if not hit_tail:
        print("   нет")


if __name__ == "__main__":
    main()
