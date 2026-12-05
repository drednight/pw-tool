#!/usr/bin/env python3
"""Финальный тест: ключ токенного режима по 56-битному оракулу.

Установлено (см. ks_solve.py):
  * keystream статический для всего захвата;
  * plaintext хвоста клиента начинается так же, как эталонный c2s.bin[76:]:
      packet kind=70 size=5, тело = WID(4) + 00
    => keystream[0:7] = ad ce f3 63 eb 9a 5c   (группа B)
       keystream[12:16] = 5b 58 ae 76

Это 56-битный оракул: ложное срабатывание практически невозможно.
Перебираем кандидатов ключей и при попадании сразу проверяем расшифровку.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
KS0 = bytes.fromhex("adcef363eb9a5c")  # keystream[0:7]
KS12 = bytes.fromhex("5b58ae76")  # keystream[12:16]


def rc4_ks(key, n):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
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


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return int.from_bytes(bytes([b & 0x1F]) + buf[p + 1:p + 4], "big"), p + 4
    return int.from_bytes(buf[p + 1:p + 5], "big"), p + 5


def gnet_scan(buf):
    p = 0
    chain = 0
    best = 0
    npkt = 0
    kinds = []
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        if size < 0 or size > 100000 or q2 + size > len(buf) or t > 0x000FFFFF:
            break
        kinds.append((p, t, size))
        npkt += 1
        chain += 1
        best = max(best, chain)
        p = q2 + size
    return best, npkt, kinds


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]

    # --- Диагностика направлений на двух соединениях.
    for pair in (
        (("92.38.244.102", 29000), ("192.168.0.19", 60555)),
        (("92.38.244.116", 29000), ("192.168.0.19", 57460)),
    ):
        (a, ap), (b, bp) = pair
        print("--- %s:%d <-> %s:%d" % (a, ap, b, bp))
        print("  сервер->клиент: %s" % bd.get((a, ap, b, bp), b"")[:32].hex(" "))
        print("  клиент->сервер: %s" % bd.get((b, bp, a, ap), b"")[:32].hex(" "))

    conns = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        conns.append((cli[3:49], cli[49:], bd.get((b, bp, a, ap), b"")))
    ta = [c[1] for c in conns if c[0][0:4] == WID_A]
    tb = [c[1] for c in conns if c[0][0:4] == WID_B]
    ct_a, ct_b = tb[0], tb[0]
    ct_a, ct_b = tb[0], ta[0]

    # Проверка самого оракула: ks[0:7] и ks[12:16] из обеих групп.
    ka = bytes(ct_a[i] ^ WID_A[i] if i < 4 else 0 for i in range(7))
    print("\nпроверка оракула:")
    print("  ks[0:7] из A: %s" % (bytes(ct_a[i] ^ WID_A[i] for i in range(4)).hex()
                                  + " (далее неизвестно)"))

    # --- Кандидаты.
    hello = conns[0][2]
    idx = hello.find(b"#3000")
    ascii_tok = hello[idx:idx + 35] if idx >= 0 else b""
    hexpart = ascii_tok[1:33] if len(ascii_tok) > 33 else b""
    try:
        hexdec = bytes.fromhex(hexpart.decode())
    except Exception:
        hexdec = b""
    ref = open("/home/user/pw-tool/examples/session/c2s.bin", "rb").read()
    parts = {
        "ascii": ascii_tok,
        "ascii_noz": ascii_tok.rstrip(b"z"),
        "ascii_hash": ascii_tok.lstrip(b"#"),
        "ascii_bin": hexdec,
        "hello": hello[:62],
        "hello_rand": hello[11:19],
        "srv5": bytes.fromhex("2f6b137aff"),
        "widA": WID_A,
        "widB": WID_B,
        "tok": conns[0][0],
        "tok_nowid": conns[0][0][4:],
        "tok32": conns[0][0][14:46],
        "magic": bytes.fromhex("092c7981"),
        "ident": b"000000001",
        "refkey_c": bytes.fromhex("b23cf8bfb3929930a81b4d87ed36418c"),
        "refkey_s": bytes.fromhex("d89b0349436a60096639f9f8d38242c8"),
        "ref_srand": bytes.fromhex("db6f5b84c67442cf5414f2ffc13a9bc5"),
        "ref_c2s_head": ref[76:140],
    }
    names = list(parts)
    cands = {}
    for nm in names:
        v = parts[nm]
        if not v:
            continue
        cands["raw:" + nm] = v
        cands["md5:" + nm] = hashlib.md5(v).digest()
        cands["sha1:" + nm] = hashlib.sha1(v).digest()
        cands["sha256:" + nm] = hashlib.sha256(v).digest()[:16]
        cands["sha512:" + nm] = hashlib.sha512(v).digest()[:16]
    for an, bn in itertools.product(names, repeat=2):
        a, b = parts[an], parts[bn]
        if not a or not b:
            continue
        cands["hmac:%s,%s" % (an, bn)] = hmac.new(a, b, hashlib.md5).digest()
        cands["md5:%s+%s" % (an, bn)] = hashlib.md5(a + b).digest()
        cands["md5:%s+%s" % (bn, an)] = hashlib.md5(b + a).digest()
    print("\nкандидатов: %d" % len(cands))

    hits = []
    for name, key in cands.items():
        k = rc4_ks(key, 20)
        if k[:7] == KS0 and k[12:16] == KS12:
            hits.append((name, key))
    print("совпадений по оракулу ks[0:7]+ks[12:16]: %d" % len(hits))
    for name, key in hits:
        print("   %-36s ключ=%s" % (name, key.hex()))

    # Отдельно: только ks[0:7] — если сработает, значит plaintext[0:7] = 46 05 WID 00.
    weak = []
    for name, key in cands.items():
        if rc4_ks(key, 7) == KS0:
            weak.append((name, key))
    print("слабых совпадений (только ks[0:7]): %d" % len(weak))
    for name, key in weak[:10]:
        print("   %-36s ключ=%s" % (name, key.hex()))


if __name__ == "__main__":
    main()
