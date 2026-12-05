#!/usr/bin/env python3
"""Поиск формулы `resp` с паролем из GameCenter.ini.

Данные лаунчера (ИЦ), секция [GamePersIds], видны такие строки:

    0.61_pl_<почта> = <ident>:<пароль>
    0.61_<почта>    = <uid>
    0.61_pltime_<почта> = <время входа>

То есть логин в игре = ident, пароль = <пароль>. У части аккаунтов в этом
же файле пароль задан явно, у остальных — `u_<PID>`, т.е. сгенерированный
лаунчером.

Учётные данные НЕ хранятся в репозитории: они передаются через
переменные окружения `PWTOOL_IDENT`, `PWTOOL_PASSWORD`, `PWTOOL_EMAIL`,
`PWTOOL_PID`. Файл `GameCenter.ini` лежит только на машине владельца.

Проверяем гипотезы вида resp_head = H(...), resp_tail = H(...) на ДВУХ
независимых сессиях: формула обязана совпасть на обеих.

    PWTOOL_IDENT=... PWTOOL_PASSWORD=... python3 tools/resp_pw.py
"""
import hashlib
import hmac
import itertools
import os

# ---------------------------------------------------------------- сессии
S = [
    {
        "name": "S1",
        "resp": "351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830",
        "chal": "87bafc762cae72a7",
        "srvid": "2d0000c0",
        "port": 61230,
        "ts": 1795776357,
    },
    {
        "name": "S2",
        "resp": "99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830",
        "chal": "ad3a83a094c1348c",
        "srvid": "330000c0",
        "port": 55322,
        "ts": 1795785485,
    },
]

IDENT = os.environ.get("PWTOOL_IDENT", "").encode()
PASSWORD = os.environ.get("PWTOOL_PASSWORD", "").encode()
EMAIL = os.environ.get("PWTOOL_EMAIL", "").encode()
PID = os.environ.get("PWTOOL_PID", "").encode()
SALT = b"#30000263f56a71582569bb6cfe69bb6d0ez"

if not (IDENT and PASSWORD):
    raise SystemExit(
        "задайте PWTOOL_IDENT и PWTOOL_PASSWORD (учётные данные из "
        "GameCenter.ini намеренно не хранятся в репозитории)"
    )


def atoms(s):
    d = {
        "pass": PASSWORD,
        "pass_md5": hashlib.md5(PASSWORD).digest(),
        "pass_md5hex": hashlib.md5(PASSWORD).hexdigest().encode(),
        "ident": IDENT,
        "email": EMAIL,
        "pid": PID,
        "salt": SALT,
        "salt0": SALT + b"\x00",
        "salt_nohash": SALT[1:],
        "chal": bytes.fromhex(s["chal"]),
        "chalhex": s["chal"].encode(),
        "chal0": bytes.fromhex(s["chal"]) + b"\x00",
        "srvid": bytes.fromhex(s["srvid"]),
        "srvid_le": bytes.fromhex(s["srvid"])[::-1],
        "port": str(s["port"]).encode(),
        "ts": str(s["ts"]).encode(),
        "magic": bytes.fromhex("092c7981"),
        "empty": b"",
    }
    # Полное приветствие сервера (62 байта) и его части.
    greet = (bytes.fromhex("013c10") + bytes.fromhex(s["srvid"]) + b"\x00" * 4
             + bytes.fromhex(s["chal"]) + bytes.fromhex("0001080800")
             + SALT + b"\x00\x00")
    d["greet"] = greet
    d["greet_head19"] = greet[:19]
    d["greet_nosalt"] = greet[:26]
    return d


HASHES = {
    "md5": lambda b: hashlib.md5(b).digest(),
    "sha1": lambda b: hashlib.sha1(b).digest(),
    "sha256": lambda b: hashlib.sha256(b).digest(),
}


def slices16(d):
    """Возможные 16-байтные куски 16-байтового хэша."""
    return [("[:16]", d[:16]), ("[0:16]", d[0:16]), ("[8:24]", d[8:24])]


def main():
    heads = [bytes.fromhex(s["resp"][:32]) for s in S]
    tails = [bytes.fromhex(s["resp"][32:]) for s in S]

    print("пароль получен из PWTOOL_PASSWORD (в вывод не печатается)")
    print("md5(пароль) = %s" % hashlib.md5(PASSWORD).hexdigest())
    print()

    # ---------- ГОЛОВА (16 байт, зависит от сессии) ----------
    print("=== ГОЛОВА: поиск 16-байтного значения ===")
    hits = []
    for s, want in zip(S, heads):
        A = atoms(s)
        names = list(A)
        for n1, n2, n3 in itertools.product(names, repeat=3):
            if len({n1, n2, n3}) < 2:
                continue
            msg = A[n1] + A[n2] + A[n3]
            for hn, hf in HASHES.items():
                d = hf(msg)
                if d[:16] == want:
                    hits.append((s["name"], "hash", hn, (n1, n2, n3)))
            for hn in HASHES:
                for kn, mn in ((n1, n2), (n2, n1), (n1, n3), (n3, n1), (n2, n3), (n3, n2)):
                    if kn == mn:
                        continue
                    d = hmac.new(A[kn], A[mn], getattr(hashlib, hn)).digest()
                    if d[:16] == want:
                        hits.append((s["name"], "hmac", hn, (kn, mn)))
    for h in hits:
        print("  ", h)
    if not hits:
        print("   нет")

    # ---------- ХВОСТ (8 байт, постоянен) ----------
    print("\n=== ХВОСТ: поиск 8-байтного значения ===")
    thits = []
    for s, want in zip(S, tails):
        A = atoms(s)
        names = list(A)
        for n1, n2, n3 in itertools.product(names, repeat=3):
            if len({n1, n2, n3}) < 2:
                continue
            msg = A[n1] + A[n2] + A[n3]
            for hn, hf in HASHES.items():
                d = hf(msg)
                for sl, v in (("[:8]", d[:8]), ("[8:16]", d[8:16]), ("[-8:]", d[-8:])):
                    if v == want:
                        thits.append((s["name"], "hash", hn, (n1, n2, n3), sl))
            for hn in HASHES:
                for kn, mn in ((n1, n2), (n2, n1), (n1, n3), (n3, n1), (n2, n3), (n3, n2)):
                    if kn == mn:
                        continue
                    d = hmac.new(A[kn], A[mn], getattr(hashlib, hn)).digest()
                    for sl, v in (("[:8]", d[:8]), ("[8:16]", d[8:16]), ("[-8:]", d[-8:])):
                        if v == want:
                            thits.append((s["name"], "hmac", hn, (kn, mn), sl))
    for h in thits:
        print("  ", h)
    if not thits:
        print("   нет")

    # ---------- Проверка кандидатов на ВТОРОЙ сессии ----------
    print("\n=== кандидаты, найденные на S1, проверяем на S2 ===")
    A2 = atoms(S[1])
    A1 = atoms(S[0])
    for h in hits:
        if h[0] != "S1":
            continue
        if h[1] == "hash":
            msg = A1[h[3][0]] + A1[h[3][1]] + A1[h[3][2]]
            d = HASHES[h[2]](msg)
        else:
            d = hmac.new(A1[h[3][0]], A1[h[3][1]], getattr(hashlib, h[2])).digest()
        msg2 = A2[h[3][0]] + A2[h[3][1]] + A2[h[3][2]] if h[1] == "hash" else None
        if h[1] == "hash":
            d2 = HASHES[h[2]](msg2)
        else:
            d2 = hmac.new(A2[h[3][0]], A2[h[3][1]], getattr(hashlib, h[2])).digest()
        print("  %s -> S2: %s" % (h, "СОВПАЛО" if d2[:16] == heads[1] else "нет"))
    for h in thits:
        if h[0] != "S1":
            continue
        if h[1] == "hash":
            d2 = HASHES[h[2]](A2[h[3][0]] + A2[h[3][1]] + A2[h[3][2]])
        else:
            d2 = hmac.new(A2[h[3][0]], A2[h[3][1]], getattr(hashlib, h[2])).digest()
        v = {"[:8]": d2[:8], "[8:16]": d2[8:16], "[-8:]": d2[-8:]}[h[4]]
        print("  %s -> S2: %s" % (h, "СОВПАЛО" if v == tails[1] else "нет"))


if __name__ == "__main__":
    main()
