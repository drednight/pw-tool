#!/usr/bin/env python3
"""Формула `resp` с паролем из GameCenter.ini — целевой перебор.

Данные лаунчера (ИЦ), секция [GamePersIds], видны такие строки:
    0.61_pl_<почта> = <ident>:<пароль>

Учётные данные намеренно не хранятся в репозитории — передаются через
переменные окружения `PWTOOL_IDENT`, `PWTOOL_PASSWORD`, `PWTOOL_EMAIL`.

Проверяем, что resp (48 hex = 24 байта) раскладывается как
    [16 байт, зависят от сессии] + [8 байт, постоянны]
и что обе части выводятся из пароля.

Формула обязана совпасть на ОБЕих сессиях (S1 и S2) — иначе это ложное
совпадение.
"""
import hashlib
import hmac
import itertools
import os

IDENT = os.environ.get("PWTOOL_IDENT", "").encode()
PASSWORD = os.environ.get("PWTOOL_PASSWORD", "").encode()
EMAIL = os.environ.get("PWTOOL_EMAIL", "").encode()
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

MDP = hashlib.md5(IDENT + PASSWORD).digest()
MDP_HEX = hashlib.md5(IDENT + PASSWORD).hexdigest().encode()


def derived(s):
    """Все «атомы», которые могут входить в формулу."""
    C = bytes.fromhex(s["chal"])
    greet = (bytes.fromhex("013c10") + bytes.fromhex(s["srvid"]) + b"\x00" * 4
             + C + bytes.fromhex("0001080800") + SALT + b"\x00\x00")
    d = {
        "P": PASSWORD,
        "I": IDENT,
        "S": SALT,
        "C": C,
        "C_hex": s["chal"].encode(),
        "C_hex_up": s["chal"].upper().encode(),
        "srvid": bytes.fromhex(s["srvid"]),
        "port": str(s["port"]).encode(),
        "ts": str(s["ts"]).encode(),
        "greet": greet,
        "greet_head19": greet[:19],
        "MD5(I+P)": MDP,
        "MD5(I+P)_hex": MDP_HEX,
        "MD5(P)": hashlib.md5(PASSWORD).digest(),
        "MD5(P)_hex": hashlib.md5(PASSWORD).hexdigest().encode(),
        "MD5(I+P+S)": hashlib.md5(IDENT + PASSWORD + SALT).digest(),
        "MD5(S+I+P)": hashlib.md5(SALT + IDENT + PASSWORD).digest(),
        "MD5(P+S)": hashlib.md5(PASSWORD + SALT).digest(),
        "MD5(S+P)": hashlib.md5(SALT + PASSWORD).digest(),
        "MD5(S)": hashlib.md5(SALT).digest(),
        "MD5(I+S)": hashlib.md5(IDENT + SALT).digest(),
        "MD5(S+I)": hashlib.md5(SALT + IDENT).digest(),
        "MD5(MDP)": hashlib.md5(MDP).digest(),
        "MD5(MDP)_hex": hashlib.md5(MDP).hexdigest().encode(),
        "SHA1(I+P)": hashlib.sha1(IDENT + PASSWORD).digest(),
        "SHA1(I+P)_hex": hashlib.sha1(IDENT + PASSWORD).hexdigest().encode(),
        "SHA1(P)": hashlib.sha1(PASSWORD).digest(),
        "email": EMAIL,
        "magic": bytes.fromhex("092c7981"),
    }
    return d


def main():
    heads = [bytes.fromhex(s["resp"][:32]) for s in S]
    tails = [bytes.fromhex(s["resp"][32:]) for s in S]
    atoms = [derived(s) for s in S]
    names = list(atoms[0])

    # ---------------- ГОЛОВА: 16 байт ----------------
    print("=== ГОЛОВА (16 байт) ===")
    found_head = []
    # одиночные хэши
    for n in names:
        for s_i, want in enumerate(heads):
            pass
    for n in names:
        ok = []
        for s_i, want in enumerate(heads):
            a = atoms[s_i][n]
            cands = {
                "md5": hashlib.md5(a).digest(),
                "sha1": hashlib.sha1(a).digest(),
                "sha256": hashlib.sha256(a).digest(),
                "md5_hex": hashlib.md5(a).hexdigest().encode(),
            }
            hit = [k for k, v in cands.items() if v[:16] == want]
            if hit:
                ok.append((s_i, hit))
        if len(ok) == len(heads):
            print("  ХИТ (одиночный):", n, ok)
            found_head.append(("single", n))

    # парные конкатенации
    for n1, n2 in itertools.product(names, repeat=2):
        for si, want in enumerate(heads):
            a = atoms[si][n1]
            b = atoms[si][n2]
            tests = {
                "md5(a+b)": hashlib.md5(a + b).digest()[:16],
                "md5(b+a)": hashlib.md5(b + a).digest()[:16],
                "sha1(a+b)": hashlib.sha1(a + b).digest()[:16],
                "sha1(b+a)": hashlib.sha1(b + a).digest()[:16],
                "sha256(a+b)": hashlib.sha256(a + b).digest()[:16],
                "hmac(a,b)": hmac.new(a, b, hashlib.md5).digest()[:16],
                "hmac(b,a)": hmac.new(b, a, hashlib.md5).digest()[:16],
                "hmac_sha1(a,b)": hmac.new(a, b, hashlib.sha1).digest()[:16],
                "hmac_sha1(b,a)": hmac.new(b, a, hashlib.sha1).digest()[:16],
                "hmac_sha256(a,b)": hmac.new(a, b, hashlib.sha256).digest()[:16],
                "hmac_sha256(b,a)": hmac.new(b, a, hashlib.sha256).digest()[:16],
            }
            for k, v in tests.items():
                if v == want:
                    print("  ХИТ %s: %s %s  [сессия %s]" % (k, n1, n2, S[si]["name"]))
                    found_head.append((k, n1, n2, si))
    if not found_head:
        print("   нет")

    # ---------------- ХВОСТ: 8 байт ----------------
    print("\n=== ХВОСТ (8 байт) ===")
    found_tail = []
    for n in names:
        for si, want in enumerate(tails):
            a = atoms[si][n]
            digs = {
                "md5": hashlib.md5(a).digest(),
                "sha1": hashlib.sha1(a).digest(),
                "sha256": hashlib.sha256(a).digest(),
                "sha512": hashlib.sha512(a).digest(),
            }
            for dk, d in digs.items():
                for sl, v in (("[:8]", d[:8]), ("[8:16]", d[8:16]), ("[-8:]", d[-8:])):
                    if v == want:
                        print("  ХИТ %s(%s)%s  [сессия %s]" % (dk, n, sl, S[si]["name"]))
                        found_tail.append((dk, n, sl, si))
            # HMAC с пустым/разными ключами не проверяем: хвост один и тот же,
            # значит в формуле нет ничего сессионного.
        # проверим, что хвост одинаков для обеих сессий при одном и том же атоме
    if not found_tail:
        print("   нет")

    # ---------------- ТОЛЬКО ПАРОЛЬ (без сессионного) ----------------
    print("\n=== хвост из ТОЛЬКО постоянных атомов (ident/pass/salt) ===")
    const = ["P", "I", "S", "MD5(I+P)", "MD5(I+P)_hex", "MD5(P)", "MD5(P)_hex",
             "MD5(I+P+S)", "MD5(S+I+P)", "MD5(P+S)", "MD5(S+P)", "MD5(S)",
             "MD5(I+S)", "MD5(S+I)", "MD5(MDP)", "SHA1(I+P)", "SHA1(I+P)_hex",
             "SHA1(P)", "email"]
    for n in const:
        a = atoms[0][n]
        digs = {
            "md5": hashlib.md5(a).digest(),
            "sha1": hashlib.sha1(a).digest(),
            "sha256": hashlib.sha256(a).digest(),
            "hmac_md5(I,P)": hmac.new(IDENT, a, hashlib.md5).digest(),
            "hmac_md5(P,I)": hmac.new(a, IDENT, hashlib.md5).digest(),
            "hmac_md5(P,S)": hmac.new(a, SALT, hashlib.md5).digest(),
            "hmac_md5(S,P)": hmac.new(SALT, a, hashlib.md5).digest(),
        }
        for dk, d in digs.items():
            for sl, v in (("[:8]", d[:8]), ("[8:16]", d[8:16]), ("[-8:]", d[-8:])):
                if v == tails[0]:
                    print("  ХИТ %s(%s)%s" % (dk, n, sl))
                    found_tail.append((dk, n, sl, 0))
    if not found_tail:
        print("   нет")


if __name__ == "__main__":
    main()
