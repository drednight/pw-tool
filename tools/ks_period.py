#!/usr/bin/env python3
"""Извлечение keystream по известному plaintext (WID) и проверка периодичности.

keystream статический для всего захвата. Позиции, где plaintext содержит WID,
определяются по XOR-разности между двумя WID-группами. На этих позициях
keystream известен: ks[p] = ct[p] XOR wid[p].

Дальше: ищем период keystream (если это не RC4, а повторяющийся XOR —
ключ находится сразу).
"""
import sys
from collections import defaultdict

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
DX = bytes(a ^ b for a, b in zip(WID_A, WID_B))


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
    n = min(len(ct_a), len(ct_b))
    dx = bytes(ct_a[i] ^ ct_b[i] for i in range(n))

    # Позиции, где разность равна XOR WID (выровненному по 4).
    ks = {}
    i = 0
    runs = []
    while i < n:
        if dx[i] == DX[i % 4]:
            j = i
            while j < n and dx[j] == DX[j % 4]:
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    print("участков с выровненным XOR WID: %d" % len(runs))
    for s, e in runs[:25]:
        print("   %5d..%5d (len %d)" % (s, e - 1, e - s))

    # Извлекаем keystream там, где участок ровно 4 байта (одно WID).
    for s, e in runs:
        if e - s == 4:
            for k in range(4):
                ks[s + k] = ct_a[s + k] ^ WID_A[k]
    print("\nизвестных байт keystream: %d" % len(ks))
    poss = sorted(ks)
    for p in poss[:40]:
        print("   ks[%4d] = %02x" % (p, ks[p]))

    # Периодичность: ищем лаг, при котором ks[p] == ks[p+lag] для всех p.
    print("\nпроверка периодичности:")
    for lag in range(1, 300):
        same = tot = 0
        for p in poss:
            if p + lag in ks:
                tot += 1
                if ks[p] == ks[p + lag]:
                    same += 1
        if tot >= 3 and same == tot:
            print("   ЛАГ %d: %d/%d совпадений — периодичность найдена" % (lag, same, tot))

    # Собираем «известный кусок keystream» и проверяем, что он одинаков
    # у всех соединений (keystream статический).
    print("\nпроверка статичности по позициям WID:")
    for idx, ct in enumerate(ta + tb):
        ok = True
        for s, e in runs:
            if e - s != 4:
                continue
            w = WID_A if idx < len(ta) else WID_B
            for k in range(4):
                if s + k < len(ct) and ct[s + k] ^ w[k] != ks[s + k]:
                    ok = False
        print("   соединение %2d: %s" % (idx, "совпадает" if ok else "РАСХОЖДЕНИЕ"))

    # Сохраняем keystream-фрагменты для следующего шага.
    out = {p: ks[p] for p in poss}
    import json

    with open("/home/user/pw-tool/tools/ks_fragments.json", "w") as f:
        json.dump(out, f)
    print("\nсохранено %d байт в tools/ks_fragments.json" % len(out))


if __name__ == "__main__":
    main()
