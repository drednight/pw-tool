#!/usr/bin/env python3
"""Решающий тест #2: выравнивание по эталону, оценка — цепочка GNET.

Оракул не зависит от предположений о формате: если выравнивание верное,
расшифровка даёт длинную цепочку GNET-пакетов (в эталоне 275/275).

Исходные факты:
  * XOR-разность шифротекста между двумя WID-группами ровно = XOR WID
    (в 11 местах по 4 байта) => keystream статический для всего захвата;
  * позиции WID в plaintext: 2, 12, 44, 48, 90, 101, 142, 153, 169, 178, 185 —
    ровно позиции WID в эталонном c2s.bin минус 76.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
REF = open("/home/user/pw-tool/examples/session/c2s.bin", "rb").read()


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

    # --- 1. Точное выравнивание WID в plaintext: ищем сдвиг, при котором
    #        ct_a[p] ^ ct_b[p] == WID_A[j] ^ WID_B[j] одинаково для всех p.
    n = min(len(ct_a), len(ct_b))
    dx = bytes(ct_a[i] ^ ct_b[i] for i in range(n))
    best = []
    for shift in range(4):
        cnt = 0
        for p in range(n):
            j = (p - shift) % 4
            if dx[p] == (WID_A[j] ^ WID_B[j]):
                cnt += 1
        best.append((cnt, shift))
    best.sort(reverse=True)
    print("сдвиги WID (cnt, shift):", best)
    shift = best[0][1]
    wid_pos = [p for p in range(n) if dx[p] == (WID_A[(p - shift) % 4] ^ WID_B[(p - shift) % 4])]
    runs = []
    for p in wid_pos:
        if runs and p == runs[-1][-1] + 1:
            runs[-1].append(p)
        else:
            runs.append([p])
    print("позиций WID: %d, участков: %d" % (len(wid_pos), len(runs)))
    for r in runs:
        print("   %5d..%5d (%d)" % (r[0], r[-1], len(r)))

    # --- 2. keystream из групп A и B: статический ли?
    ks_a = {p: ct_a[p] ^ WID_A[(p - shift) % 4] for p in wid_pos}
    ks_b = {p: ct_b[p] ^ WID_B[(p - shift) % 4] for p in wid_pos}
    diff = [p for p in wid_pos if ks_a[p] != ks_b[p]]
    print("\nkeystream A vs B: расхождений %d из %d -> %s"
          % (len(diff), len(wid_pos), "СТАТИЧЕН" if not diff else "РАЗНЫЙ"))
    if diff:
        print("   расхождения на позициях:", diff[:20])

    # --- 3. Выравнивание с эталоном: keystream = ct_b XOR ref[off:],
    #        проверяем цепочку GNET на расшифровке группы A.
    print("\nвыравнивание с эталоном (оценка — цепочка GNET):")
    bestr = None
    for off in range(0, 200):
        m = min(len(ct_a), len(ct_b), len(REF) - off)
        if m < 400:
            continue
        ks = bytes(ct_b[i] ^ REF[off + i] for i in range(m))
        pt_a = bytes(ct_a[i] ^ ks[i] for i in range(m))
        chain, npkt, _ = gnet_scan(pt_a)
        if bestr is None or chain > bestr[0]:
            bestr = (chain, off, m, npkt)
        if chain >= 20:
            print("   сдвиг %3d: цепочка=%d пакетов=%d" % (off, chain, npkt))
    chain, off, m, npkt = bestr
    print("   лучший: сдвиг %d, цепочка=%d, пакетов=%d" % (off, chain, npkt))

    # --- 4. Прямая проверка: совпадает ли расшифровка с эталоном (с заменой WID)?
    ks = bytes(ct_b[i] ^ REF[off + i] for i in range(m))
    pt_a = bytes(ct_a[i] ^ ks[i] for i in range(m))
    exp = bytearray(REF[off:off + m])
    for p in range(m):
        if exp[p:p + 4] == WID_B:
            exp[p:p + 4] = WID_A
    same = sum(1 for i in range(m) if pt_a[i] == exp[i])
    print("   совпадение с эталоном: %d/%d (%.1f%%)" % (same, m, 100.0 * same / m))

    # --- 5. Статичность keystream по всем 16 соединениям на позициях WID.
    print("\nстатичность по всем 16 соединениям:")
    for idx, (wid, ct) in enumerate(
        [(c[0][0:4], c[1]) for c in conns]
    ):
        bad = sum(
            1 for p in wid_pos if p < len(ct) and (ct[p] ^ wid[(p - shift) % 4]) != ks_a[p]
        )
        print("   соединение %2d: расхождений %d" % (idx, bad))


if __name__ == "__main__":
    main()
