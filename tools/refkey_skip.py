#!/usr/bin/env python3
"""Эталонные ключи + поиск сдвига RC4-потока.

Стратегия rust/src/recover.rs: если запись началась с середины соединения,
ключ мог остаться тем же (тот же логин), а сдвиг ключевого потока — нет.
Ищем позицию, где эталонный keystream совпадает с оракулом.

Оракул клиента: ad ce f3 63 eb 9a (позиции 0..5),
                5b 58 ae 76 (12..15), 19 c5 e0 25 (44..47), 69 3e 95 c0 (48..51).
Оракул сервера: 43 53 26 47 6a fb ff (позиции 0..6).
"""
import hashlib
import hmac
import sys

MAX_SKIP = 4 * 1024 * 1024

KEYS = {
    "key_c_ref": "4118a4c68cde8ba23919295af9ac74de",
    "key_s_ref": "0c0c7e601c02d03363089535b23464d3",
    "key_c_ref2": "c4ce19c234848f0381758e28eed2f541",
    "key_s_ref2": "cd9852bce658bd4ddaa03bd2d64fe550",
}
CLI_ORACLE = [(0, bytes.fromhex("adcef363eb9a")),
              (12, bytes.fromhex("5b58ae76")),
              (44, bytes.fromhex("19c5e025")),
              (48, bytes.fromhex("693e95c0"))]
SRV_ORACLE = [(0, bytes.fromhex("435326476afbff"))]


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


def search(key, oracle, label):
    ks = rc4_ks(key, MAX_SKIP + 256)
    hits = []
    for pos, pat in oracle:
        patlen = len(pat)
        idx = 0
        while True:
            idx = ks.find(pat, idx)
            if idx < 0:
                break
            hits.append((pos, idx))
            idx += 1
            if len(hits) > 40:
                break
    print("  %-12s: %s" % (label, hits if hits else "совпадений нет"))
    return hits


def main():
    print("поиск сдвига для эталонных ключей")
    for name, hexk in KEYS.items():
        k = bytes.fromhex(hexk)
        print("%s = %s" % (name, hexk))
        search(k, CLI_ORACLE, "клиент")
        search(k, SRV_ORACLE, "сервер")

    # а ещё: ключи, полученные по классической формуле с эталонными входными
    ident = b"153909633"
    resp = b"09b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830"
    srand = bytes.fromhex("db6f5b84c67442cf5414f2ffc13a9bc5")
    crand = bytes.fromhex("4535e6ee7e5cfa67d42ae2a8e5e7c8e")
    for nm, msg in (("resp+srand", resp + srand), ("resp+crand", resp + crand)):
        k = hmac.new(ident, msg, hashlib.md5).digest()
        print("hmac(ident,%s) = %s" % (nm, k.hex()))
        search(k, CLI_ORACLE, "клиент")
        search(k, SRV_ORACLE, "сервер")


if __name__ == "__main__":
    main()
