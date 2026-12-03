#!/usr/bin/env python3
"""Проверка формулы ключа (ASCII resp против hex-декодированного) и
поиск происхождения resp.

Данные:
  S1 (capture1.pcapng):  resp_ascii=351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830
                        srand=6d18569c91080d029391f40066e4f4ce
                        key_c=c4ce19c234848f0381758e28eed2f541
                        key_s=cd9852bce658bd4ddaa03bd2d64fe550
  S2 (reference):        resp_ascii=99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830
                        srand=db6f5b84c67442cf5414f2ffc13a9bc5
                        key_c=4118a4c68cde8ba23919295af9ac74de
                        key_s=0c0c7e601c02d03363089535b23464d3
"""
import hashlib
import hmac
import itertools

IDENT = b"153909633"
TAIL = bytes.fromhex("16a8fa3a37363830")

S1 = dict(resp="351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830",
          srand=bytes.fromhex("6d18569c91080d029391f40066e4f4ce"),
          crand=bytes.fromhex("b002ce4f8e3be8f500ff905fdc57fff2"),
          kc="c4ce19c234848f0381758e28eed2f541",
          ks="cd9852bce658bd4ddaa03bd2d64fe550")
S2 = dict(resp="99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830",
          srand=bytes.fromhex("db6f5b84c67442cf5414f2ffc13a9bc5"),
          crand=bytes.fromhex("45225e23985d5490a76ab50a9e9c2106"),
          kc="4118a4c68cde8ba23919295af9ac74de",
          ks="0c0c7e601c02d03363089535b23464d3")
SES = [("S1", S1), ("S2", S2)]


def hm(k, m):
    return hmac.new(k, m, hashlib.md5).digest()


def md5(x):
    return hashlib.md5(x).digest()


def main():
    print("### 1. Точная форма формулы key_c")
    for name, S in SES:
        r_ascii = S["resp"].encode()
        r_hex = bytes.fromhex(S["resp"])
        cands = {
            "HMAC(ident, resp_ascii||srand)": hm(IDENT, r_ascii + S["srand"]),
            "HMAC(ident, resp_hex||srand)": hm(IDENT, r_hex + S["srand"]),
            "HMAC(ident, srand||resp_ascii)": hm(IDENT, S["srand"] + r_ascii),
            "HMAC(ident, srand||resp_hex)": hm(IDENT, S["srand"] + r_hex),
            "MD5(ident+resp_ascii+srand)": md5(IDENT + r_ascii + S["srand"]),
            "MD5(ident+resp_hex+srand)": md5(IDENT + r_hex + S["srand"]),
        }
        print(" %s:" % name)
        for k, v in cands.items():
            mark = "  <== MATCH" if v.hex() == S["kc"] else ""
            print("    %-32s %s%s" % (k, v.hex(), mark))

    print("\n### 2. Точная форма формулы key_s")
    for name, S in SES:
        r_ascii = S["resp"].encode()
        r_hex = bytes.fromhex(S["resp"])
        cands = {
            "HMAC(ident, resp_ascii||crand)": hm(IDENT, r_ascii + S["crand"]),
            "HMAC(ident, resp_hex||crand)": hm(IDENT, r_hex + S["crand"]),
            "HMAC(ident, crand||resp_ascii)": hm(IDENT, S["crand"] + r_ascii),
            "HMAC(ident, crand||resp_hex)": hm(IDENT, S["crand"] + r_hex),
        }
        print(" %s:" % name)
        for k, v in cands.items():
            mark = "  <== MATCH" if v.hex() == S["ks"] else ""
            print("    %-32s %s%s" % (k, v.hex(), mark))

    print("\n### 3. Постоянный хвост resp: откуда он?")
    for label, msg in [
            ("MD5(ident)", md5(IDENT)),
            ("MD5(ident_ascii_text)", md5(b"153909633")),
            ("MD5(ident+T)", md5(IDENT + b"T")),
            ("MD5(ident+0)", md5(IDENT + b"0")),
    ]:
        print("    %-24s %s   tail? %s" % (label, msg.hex(), msg[:8] == TAIL))

    print("\n### 4. Голова resp: MD5 от известных величин")
    # атомы, доступные в каждой сессии
    for name, S in SES:
        head = bytes.fromhex(S["resp"][:32])
        print("  %s head=%s" % (name, head.hex()))
        atoms = {
            "ident": IDENT,
            "srand": S["srand"],
            "crand": S["crand"],
            "tail": TAIL,
            "resp_ascii": S["resp"].encode(),
            "resp_hex": bytes.fromhex(S["resp"]),
        }
        found = []
        for a, b in itertools.product(atoms, repeat=2):
            for fn, f in (("md5(a+b)", lambda x, y: md5(x + y)),
                          ("md5(b+a)", lambda x, y: md5(y + x)),
                          ("hmac(a,b)", lambda x, y: hm(x, y)),
                          ("hmac(b,a)", lambda x, y: hm(y, x))):
                v = f(atoms[a], atoms[b])
                if v[:16] == head:
                    found.append((fn, a, b))
        print("     двухаргументные: %s" % (found if found else "нет"))


if __name__ == "__main__":
    main()
