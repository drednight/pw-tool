#!/usr/bin/env python3
"""Широкий структурированный поиск ключа режима 0x451.

Оракул (keystream клиента, общий для всех 17 соединений):
  ks[0:6]   = ad ce f3 63 eb 9a   (из `46 05 <WID>` в токенных потоках)
  ks[12:16] = 5b 58 ae 76          (WID в теле пакета)
  ks[44:48] = 19 c5 e0 25
  ks[48:52] = 69 3e 95 c0

Атомы, которые точно известны из записи:
  * ident = "153909633"   — тот же аккаунт, что в эталоне (ASCII-токен в hello)
  * srand текущей сессии = 46 9b 19 07 71 da 70 27 21 de 18 a0 ed 0a 8b ce
    (открытый `02 12 10 <16>` от сервера .102)
  * ASCII-токен сервера = "30000263f56a71582569bb6cfe69bb6d0ez"
  * WID, магия сессии, эталонные ключи, эталонный resp.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"

ORACLE = {
    0: 0xAD, 1: 0xCE, 2: 0xF3, 3: 0x63, 4: 0xEB, 5: 0x9A,
    12: 0x5B, 13: 0x58, 14: 0xAE, 15: 0x76,
    44: 0x19, 45: 0xC5, 46: 0xE0, 47: 0x25,
    48: 0x69, 49: 0x3E, 50: 0x95, 51: 0xC0,
}
MAXP = 52

IDENT = b"153909633"
RESP_REF = b"09b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830"
TOKEN = b"30000263f56a71582569bb6cfe69bb6d0ez"
MAGIC = bytes.fromhex("092c7981")
WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
KEY_C_REF = bytes.fromhex("4118a4c68cde8ba23919295af9ac74de")
KEY_S_REF = bytes.fromhex("0c0c7e601c02d03363089535b23464d3")
SRAND_CUR = bytes.fromhex("469b190771da702721de18a0ed0a8bce")
CRAND_PART = bytes.fromhex("184155")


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


def build_atoms():
    atoms = {
        "ident": IDENT,
        "ident_hex": IDENT.hex().encode(),
        "resp_ref": RESP_REF,
        "resp_ref_hexdec": bytes.fromhex(RESP_REF.decode()),
        "token": TOKEN,
        "token_hash": b"#" + TOKEN,
        "token_hexdec": bytes.fromhex("30000263f56a71582569bb6cfe69bb6d0e"),
        "token_hi": TOKEN.upper(),
        "srand": SRAND_CUR,
        "srand18": b"\x10" + SRAND_CUR,
        "crand3": CRAND_PART,
        "magic": MAGIC,
        "wid_a": WID_A,
        "wid_b": WID_B,
        "key_c_ref": KEY_C_REF,
        "key_s_ref": KEY_S_REF,
        "empty": b"",
    }
    # «соль» из записи: 32-байтные клиентские рандомы и серверные тела
    segs, _ = collect(P)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    for k, buf in bd.items():
        if k[1] == 29000 and len(buf) > 49 and buf[:3] == b"\x84\x51":
            atoms["rand_%d" % k[3]] = buf[17:49]
    return atoms


def main():
    atoms = build_atoms()
    names = sorted(atoms)
    print("атомов: %d" % len(names))
    found = []

    def test(desc, key):
        try:
            if check(key):
                found.append((desc, key))
                print("*** СОВПАЛО: %s -> %s" % (desc, key.hex()))
                return True
        except Exception:
            pass
        return False

    # 1) одно- и двухаргументные формулы
    for a, b in itertools.product(names, repeat=2):
        x, y = atoms[a], atoms[b]
        test("md5(%s+%s)" % (a, b), hashlib.md5(x + y).digest())
        test("md5(%s+%s)" % (b, a), hashlib.md5(y + x).digest())
        test("hmac(%s,%s)" % (a, b), hmac.new(x, y, hashlib.md5).digest())
        test("hmac(%s,%s)" % (b, a), hmac.new(y, x, hashlib.md5).digest())
        test("md5(%s.hex+%s.hex)" % (a, b), hashlib.md5(x.hex().encode() + y.hex().encode()).digest())
        test("sha1(%s+%s)[:16]" % (a, b), hashlib.sha1(x + y).digest()[:16])
        test("sha256(%s+%s)[:16]" % (a, b), hashlib.sha256(x + y).digest()[:16])
        test("md5(%s+%s)rev" % (a, b), hashlib.md5(x[::-1] + y[::-1]).digest())
    print("  двухаргументные формулы: %d кандидатов, совпадений %d"
          % (len(names) ** 2 * 10, len(found)))

    # 2) одиночные
    for a in names:
        x = atoms[a]
        test("raw:" + a, x)
        test("md5:" + a, hashlib.md5(x).digest())
        test("sha1:" + a, hashlib.sha1(x).digest()[:16])
        test("sha256:" + a, hashlib.sha256(x).digest()[:16])
        test("hmac(ident,%s)" % a, hmac.new(IDENT, x, hashlib.md5).digest())
        test("md5(ident+%s)" % a, hashlib.md5(IDENT + x).digest())
        test("md5(%s+ident)" % a, hashlib.md5(x + IDENT).digest())

    # 3) трёхаргументные (только «осмысленные» атомы)
    core = ["ident", "resp_ref", "token", "srand", "srand18", "crand3", "magic",
            "wid_b", "wid_a", "key_c_ref", "key_s_ref", "resp_ref_hexdec"]
    for a, b, c in itertools.product(core, repeat=3):
        x, y, z = atoms[a], atoms[b], atoms[c]
        test("md5(%s+%s+%s)" % (a, b, c), hashlib.md5(x + y + z).digest())
        test("hmac(%s,%s+%s)" % (a, b, c), hmac.new(x, y + z, hashlib.md5).digest())

    print("\nитого совпадений: %d" % len(found))
    for d, k in found:
        print("  %s -> %s" % (d, k.hex()))


if __name__ == "__main__":
    main()
