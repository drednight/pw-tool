#!/usr/bin/env python3
"""Извлечение keystream токенного режима по известному plaintext (WID).

Установлено:
  * keystream ОДИН И ТОТ ЖЕ для всех 16 соединений и для обеих WID-групп;
  * plaintext содержит WID в нескольких местах => keystream известен там.

Скрипт:
  1. находит выравнивание WID в plaintext и все позиции WID;
  2. извлекает байты keystream и проверяет их согласованность по всем
     16 соединениям (это и есть строгая проверка статичности);
  3. ищет период keystream (повторяющийся XOR) и проверяет RC4-кандидатов.
"""
import hashlib
import hmac
import itertools
import json
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
DX = bytes(a ^ b for a, b in zip(WID_A, WID_B))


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
    ta = [(c[0][0:4], c[1]) for c in conns if c[0][0:4] == WID_A]
    tb = [(c[0][0:4], c[1]) for c in conns if c[0][0:4] == WID_B]
    ct_a, ct_b = ta[0][1], tb[0][1]
    n = min(len(ct_a), len(ct_b))
    dx = bytes(ct_a[i] ^ ct_b[i] for i in range(n))

    # 1. Выравнивание: ищем сдвиг o, при котором dx[p] == DX[(p-o)%4] чаще всего.
    best_o, best_cnt = 0, -1
    for o in range(4):
        cnt = sum(1 for p in range(n) if dx[p] == DX[(p - o) % 4])
        if cnt > best_cnt:
            best_o, best_cnt = o, cnt
    print("выравнивание WID в plaintext: o=%d, совпадений %d из %d" % (best_o, best_cnt, n))
    o = best_o
    wid_pos = [p for p in range(n) if dx[p] == DX[(p - o) % 4]]
    print("позиций WID: %d" % len(wid_pos))
    # группировка
    runs = []
    for p in wid_pos:
        if runs and p == runs[-1][-1] + 1:
            runs[-1].append(p)
        else:
            runs.append([p])
    print("участков: %d, длины: %s" % (len(runs), [len(r) for r in runs[:30]]))

    # 2. Извлечение keystream.
    ks = {}
    for p in wid_pos:
        ks[p] = ct_a[p] ^ WID_A[(p - o) % 4]
    print("известных байт keystream: %d" % len(ks))

    # 3. Строгая проверка: те же байты keystream из ВСЕХ 16 соединений.
    bad = 0
    for wid, ct in ta + tb:
        for p, v in ks.items():
            if p < len(ct) and ct[p] ^ wid[(p - o) % 4] != v:
                bad += 1
    print("расхождений по всем 16 соединениям: %d %s" % (bad, "(СТАТИЧНО)" if bad == 0 else ""))

    poss = sorted(ks)
    print("\nkeystream-фрагменты:")
    for i in range(0, len(poss), 12):
        chunk = poss[i:i + 12]
        print("   " + " ".join("%d:%02x" % (p, ks[p]) for p in chunk))

    # 4. Периодичность.
    print("\nпоиск периода:")
    for lag in range(1, 400):
        same = tot = 0
        for p in poss:
            if p + lag in ks:
                tot += 1
                if ks[p] == ks[p + lag]:
                    same += 1
        if tot >= 3 and same == tot:
            print("   ЛАГ %d: %d/%d — периодичность!" % (lag, same, tot))
    print("   (пусто = период не найден)")

    with open("/home/user/pw-tool/tools/ks_fragments.json", "w") as f:
        json.dump({"align": o, "ks": {str(p): ks[p] for p in poss}}, f)

    # 5. RC4-кандидаты по 32-битному оракулу ks[2:6] и ks[12:16].
    ks26 = bytes(ks[p] for p in (2, 3, 4, 5)) if all(p in ks for p in (2, 3, 4, 5)) else None
    ks1215 = bytes(ks[p] for p in (12, 13, 14, 15)) if all(p in ks for p in (12, 13, 14, 15)) else None
    print("\nks[2:6]  = %s" % (ks26.hex() if ks26 else "нет"))
    print("ks[12:16]= %s" % (ks1215.hex() if ks1215 else "нет"))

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
        "GN": b"GN/",
        "srv5": bytes.fromhex("2f6b137aff"),
        "widA": WID_A,
        "widB": WID_B,
        "tok": conns[0][0],
        "tok32": conns[0][0][14:46],
        "magic": bytes.fromhex("092c7981"),
        "ident": b"153909633",
        "refkey_c": bytes.fromhex("4118a4c68cde8ba23919295af9ac74de"),
        "refkey_s": bytes.fromhex("0c0c7e601c02d03363089535b23464d3"),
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
        k = rc4_ks(key, 20)
        if ks26 and k[2:6] == ks26:
            hits.append((name, key, "ks[2:6]"))
        if ks1215 and k[12:16] == ks1215:
            hits.append((name, key, "ks[12:16]"))
    print("совпадений по оракулу: %d" % len(hits))
    for name, key, which in hits:
        print("   %-34s %s ключ=%s" % (name, which, key.hex()))


if __name__ == "__main__":
    main()
