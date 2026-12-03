#!/usr/bin/env python3
"""Решающая проверка: plaintext токенного режима = эталонный c2s.bin (сдвиг).

Факты:
  * keystream статический (XOR-разность между WID-группами == XOR WID);
  * позиции WID в текущем хвосте: 2, 12, 44, 48, 90, 101, 142, 153, 169, 178, 185
    — ровно позиции WID в эталонном c2s.bin минус 76.

Значит plaintext текущего хвоста = эталонный c2s.bin[76:] (с подменой WID).
Отсюда keystream = ciphertext XOR plaintext — и расшифровка проверяется
на ДРУГОМ соединении (группа A): там plaintext = тот же эталон с WID=0013ced1.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")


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
    ref = open("/home/user/pw-tool/examples/session/c2s.bin", "rb").read()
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
    ct_b, ct_a = tb[0], ta[0]
    print("длины: ctA=%d ctB=%d" % (len(ct_a), len(ct_b)))

    # Перебор сдвига: ks = ct_B XOR ref[o:], проверяем на ct_A.
    best = None
    for o in range(60, 140):
        n = min(len(ct_b), len(ref) - o, len(ct_a))
        if n < 500:
            continue
        ks = bytes(ct_b[i] ^ ref[o + i] for i in range(n))
        # Проверка на ct_A: ожидаем ref[o:] с подменой WID
        exp = bytearray(ref[o:o + n])
        wid_at = [i for i in range(n) if ref[o + i:o + i + 4] == WID_B]
        for i in wid_at:
            exp[i:i + 4] = WID_A
        pt = bytes(ct_a[i] ^ ks[i] for i in range(n))
        match = sum(1 for i in range(n) if pt[i] == exp[i])
        # доля совпадений по позициям WID
        wm = sum(1 for i in wid_at if pt[i:i + 4] == WID_A)
        if best is None or match > best[0]:
            best = (match, o, n, wm, len(wid_at))
        if match > n * 0.9:
            print(
                "сдвиг %d: совпадение %d/%d (%.1f%%), WID-позиций ок %d/%d"
                % (o, match, n, 100.0 * match / n, wm, len(wid_at))
            )
    match, o, n, wm, nw = best
    print("\nлучший сдвиг %d: совпадение %d/%d (%.1f%%), WID %d/%d" % (o, match, n, 100.0 * match / n, wm, nw))

    # Если сдвиг найден — строим keystream и проверяем цепочку GNET.
    n = min(len(ct_a), len(ref) - o)
    ks = bytes(ct_b[i] ^ ref[o + i] for i in range(n))
    pt = bytes(ct_a[i] ^ ks[i] for i in range(n))
    chain, npkt = gnet_scan(pt)
    print("GNET по расшифровке ctA: цепочка=%d пакетов=%d" % (chain, npkt))
    print("первые 64 байта расшифровки: %s" % pt[:64].hex(" "))
    print("эталон                    : %s" % ref[o:o + 64].hex(" "))


if __name__ == "__main__":
    main()
