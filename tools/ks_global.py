#!/usr/bin/env python3
"""Ключевой тест: один ли keystream у обеих WID-групп.

Если keystream общий (H1), то XOR шифротекстов двух групп равен XOR их
plaintext'ов: нули везде, кроме позиций WID (там 7b732fe1).
Если keystream свой у каждой группы (H2), то d[i] = ks_A[i]^ks_B[i] —
псевдослучайная последовательность (ненулевая почти везде).

Заодно собираем все позиции WID -> расширяем оракул keystream.
"""
import sys
from collections import Counter

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
WD = bytes(a ^ b for a, b in zip(WID_A, WID_B))


def groups(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    ga, gb, sa, sb = [], [], [], []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        if cli[3:7] == WID_A:
            ga.append(cli[49:])
            sa.append(srv)
        elif cli[3:7] == WID_B:
            gb.append(cli[49:])
            sb.append(srv)
    return ga, gb, sa, sb


def common_prefix(list_of):
    if not list_of:
        return 0
    m = min(len(x) for x in list_of)
    for i in range(m):
        v = list_of[0][i]
        for x in list_of[1:]:
            if x[i] != v:
                return i
    return m


def analyze(name, la, lb):
    if not la or not lb:
        print("%s: нет данных" % name)
        return
    best = None
    for ia, a in enumerate(la):
        for ib, b in enumerate(lb):
            n = min(len(a), len(b))
            d = bytes(a[i] ^ b[i] for i in range(n))
            z = d.count(0)
            w = d.count(WD)
            score = z + w
            if best is None or score > best[0]:
                best = (score, ia, ib, d, n, z, w)
    score, ia, ib, d, n, zero, wd = best
    print("\n=== %s: лучшая пара A#%d / B#%d, общий префикс групп = %d ==="
          % (name, ia, ib, n))
    print("  d==0: %d (%.1f%%)   d==XOR_WID: %d   прочее: %d"
          % (zero, 100.0 * zero / n, wd, n - zero - wd))
    cnt = Counter(d)
    pos = [i for i in range(n) if d[i] == WD]
    blocks = []
    i = 0
    while i < len(pos):
        if i + 3 < len(pos) and pos[i + 1] == pos[i] + 1 and pos[i + 2] == pos[i] + 2 \
                and pos[i + 3] == pos[i] + 3:
            blocks.append(pos[i])
            i += 4
        else:
            i += 1
    print("  блоков WID (подряд 4): %d -> %s" % (len(blocks), blocks[:24]))
    other = sorted(k for k in cnt if k not in (0, WD))
    print("  прочие значения d: %d разных, примеры: %s"
          % (len(other), [(hex(k), cnt[k]) for k in other[:6]]))
    return blocks


def main():
    path = sys.argv[1]
    ga, gb, sa, sb = groups(path)
    print("соединений: A=%d B=%d" % (len(ga), len(gb)))
    print("общий префикс клиента внутри A: %d" % common_prefix(ga))
    print("общий префикс клиента внутри B: %d" % common_prefix(gb))
    print("общий префикс сервера внутри A: %d" % common_prefix(sa))
    print("общий префикс сервера внутри B: %d" % common_prefix(sb))
    blocks = analyze("клиент A vs B", ga, gb)
    analyze("сервер A vs B", sa, sb)


if __name__ == "__main__":
    main()
