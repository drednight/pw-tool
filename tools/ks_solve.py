#!/usr/bin/env python3
"""Извлечение keystream токенного режима по эталонному plaintext.

Ключевой факт (проверяется здесь):
  * XOR-разность шифротекста между двумя WID-группами ровно = XOR WID
    => keystream ОДИН И ТОТ ЖЕ для всего захвата;
  * plaintext текущего хвоста клиента = эталонный examples/session/c2s.bin
    со сдвигом 76 (эталон — та же учётка, WID 7b60e130 = группа B).

Отсюда keystream = ciphertext XOR plaintext эталона. Скрипт:
  1. находит сдвиг по оракулу WID (не зависит от формата);
  2. измеряет, сколько байт plaintext совпадает с эталоном;
  3. извлекает keystream и проверяет, что он одинаков у групп A и B;
  4. проверяет RC4-кандидатов по извлечённому keystream.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
REF = open("/home/user/pw-tool/examples/session/c2s.bin", "rb").read()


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
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        if size < 0 or size > 100000 or q2 + size > len(buf) or t > 0x000FFFFF:
            break
        npkt += 1
        chain += 1
        best = max(best, chain)
        p = q2 + size
    return best, npkt


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    conns = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        conns.append((cli[3:49], cli[49:], bd.get((b, bp, a, ap), b"")))
    ta = [c[1] for c in conns if c[0][0:4] == WID_A]
    tb = [c[1] for c in conns if c[0][0:4] == WID_B]
    ct_a, ct_b = ta[0], tb[0]

    # --- 1. Оракул: ks[2:6] = ct[2:6] XOR WID (WID начинается с позиции 2).
    ks_a = bytes(ct_a[2 + i] ^ WID_A[i] for i in range(4))
    ks_b = bytes(ct_b[2 + i] ^ WID_B[i] for i in range(4))
    print("ks[2:6] из A: %s   из B: %s  -> %s"
          % (ks_a.hex(), ks_b.hex(), "СОВПАДАЕТ" if ks_a == ks_b else "НЕТ"))
    ks12_a = bytes(ct_a[12 + i] ^ WID_A[i] for i in range(4))
    ks12_b = bytes(ct_b[12 + i] ^ WID_B[i] for i in range(4))
    print("ks[12:16] из A: %s  из B: %s -> %s"
          % (ks12_a.hex(), ks12_b.hex(), "СОВПАДАЕТ" if ks12_a == ks12_b else "НЕТ"))

    # --- 2. Сдвиг относительно эталона: ищем, где ks[2:6] сходится.
    print("\nпоиск сдвига по эталону (по ks[2:6]):")
    off = None
    for o in range(0, 200):
        if o + 6 > len(REF):
            break
        if bytes(REF[o + 2 + i] ^ ct_b[2 + i] for i in range(4)) == ks_b:
            print("   сдвиг %d: ks[2:6] сходится" % o)
            if off is None:
                off = o
    if off is None:
        print("   сдвиг не найден")
        return
    print("   выбран сдвиг %d" % off)

    # --- 3. Сколько байт plaintext совпадает с эталоном.
    n = min(len(ct_a), len(ct_b), len(REF) - off)
    ks_a = bytes(ct_a[i] ^ REF[off + i] for i in range(n))
    ks_b = bytes(ct_b[i] ^ REF[off + i] for i in range(n))
    agree = 0
    for i in range(n):
        if ks_a[i] == ks_b[i]:
            agree += 1
        else:
            break
    print("\nбайт, где keystream A и B совпадает подряд: %d" % agree)
    same = sum(1 for i in range(n) if ks_a[i] == ks_b[i])
    print("всего совпадений A/B: %d из %d (%.1f%%)" % (same, n, 100.0 * same / n))

    # keystream = ct_b XOR ref, на участке где A и B совпадают.
    ks = ks_b[:agree]
    print("\nkeystream (первые %d байт): %s" % (min(64, agree), ks[:64].hex(" ")))

    # Проверка: расшифровка группы A этим keystream должна дать эталон с
    # подменой WID; и цепочка GNET должна быть длинной.
    pt_a = bytes(ct_a[i] ^ ks[i] for i in range(min(agree, len(ct_a))))
    chain, npkt = gnet_scan(pt_a)
    print("GNET по расшифровке: цепочка=%d пакетов=%d" % (chain, npkt))
    exp = bytearray(REF[off:off + agree])
    for i in range(len(exp) - 3):
        if exp[i:i + 4] == WID_B:
            exp[i:i + 4] = WID_A
    same_pt = sum(1 for i in range(agree) if pt_a[i] == exp[i])
    print("совпадение расшифровки с эталоном: %d/%d (%.1f%%)"
          % (same_pt, agree, 100.0 * same_pt / max(1, agree)))
    print("первые 48 байт расшифровки: %s" % pt_a[:48].hex(" "))

    # --- 4. RC4-кандидаты по извлечённому keystream.
    hello = conns[0][2]
    idx = hello.find(b"#3000")
    ascii_tok = hello[idx:idx + 35] if idx >= 0 else b""
    hexpart = ascii_tok[1:-1] if ascii_tok else b""
    try:
        hexdec = bytes.fromhex(hexpart.decode())
    except Exception:
        hexdec = b""
    parts = {
        "ascii": ascii_tok,
        "ascii_hex": hexpart,
        "ascii_bin": hexdec,
        "hello": hello[:62],
        "hello_rand": hello[11:19],
        "srv5": bytes.fromhex("2f6b137aff"),
        "widA": WID_A,
        "widB": WID_B,
        "tok": conns[0][0],
        "tok32": conns[0][0][14:46],
        "magic": bytes.fromhex("092c7981"),
        "ident": b"153909633",
        "refkey_c": bytes.fromhex("4118a4c68cde8ba23919295af9ac74de"),
        "refkey_s": bytes.fromhex("0c0c7e601c02d03363089535b23464d3"),
        "ref_srand": bytes.fromhex("db6f5b84c67442cf5414f2ffc13a9bc5"),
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
        k = rc4_ks(key, 64)
        if ks[: min(16, agree)] == k[: min(16, agree)]:
            hits.append((name, key))
    print("совпадений по извлечённому keystream: %d" % len(hits))
    for name, key in hits:
        print("   %-34s ключ=%s" % (name, key.hex()))

    # Может, keystream — это не RC4, а сам эталон? Периодичность уже исключена.
    print("\nпервые 64 байта keystream: %s" % ks[:64].hex(" "))


if __name__ == "__main__":
    main()
