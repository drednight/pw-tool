#!/usr/bin/env python3
"""Структурный анализ токенного режима: где в plaintext лежит WID.

Факт: XOR-разность шифротекста между двумя WID-группами В РЕЗУЛЬТАТЕ РАВНА
XOR самих WID на некоторых позициях. Это возможно, если:
  (а) keystream статический, а plaintext содержит WID; или
  (б) поток вообще не зашифрован.

Определяем позиции WID в plaintext и характер keystream.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def load(path):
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
    return conns


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return int.from_bytes(bytes([b & 0x1F]) + buf[p + 1:p + 4], "big"), p + 4
    return int.from_bytes(buf[p + 1:p + 5], "big"), p + 5


def gnet_chain(buf):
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


def analyze_pair(tag, tails_a, tails_b, wid_a, wid_b):
    n = min(len(t) for t in tails_a + tails_b)
    dx = bytes(wid_a[i % 4] ^ wid_b[i % 4] for i in range(4))
    print("\n=== %s ===" % tag)
    print("WID A=%s B=%s, XOR=%s" % (wid_a.hex(), wid_b.hex(), dx.hex()))
    # позиции, где разность стабильно равна XOR WID
    hits = []
    for p in range(n):
        vals = set()
        for ta in tails_a:
            for tb in tails_b:
                vals.add(ta[p] ^ tb[p])
        if vals == {dx[p % 4]}:
            hits.append(p)
    # группируем в непрерывные участки
    runs = []
    for p in hits:
        if runs and p == runs[-1][-1] + 1:
            runs[-1].append(p)
        else:
            runs.append([p])
    runs = [r for r in runs if len(r) >= 3]
    print("участков с WID (>=3 байт): %d, позиций: %d" % (len(runs), len(hits)))
    for r in runs[:20]:
        print("   позиции %d..%d (длина %d)" % (r[0], r[-1], len(r)))
    # выравнивание и keystream
    ks = {}
    align_err = 0
    for r in runs:
        base = r[0]
        # индекс байта WID внутри блока: ищем, где diff == dx[0]
        for off in range(len(r)):
            if dx[0] in [dx[(base + off + k - r[0]) % 4] for k in range(len(r))]:
                pass
        # проще: для каждого сдвига проверяем согласованность
        best_off = None
        for off in range(4):
            ok = True
            for k, p in enumerate(r):
                j = (p - base + off) % 4
                if p - base + off < 0:
                    ok = False
                    break
                if tails_a[0][p] ^ wid_a[j] != tails_b[0][p] ^ wid_b[j]:
                    ok = False
                    break
            if ok:
                best_off = off
                break
        if best_off is None:
            align_err += 1
            continue
        for k, p in enumerate(r):
            j = (p - base + best_off) % 4
            ks[p] = tails_a[0][p] ^ wid_a[j]
    print("выравнивание не найдено для %d участков" % align_err)
    if ks:
        poss = sorted(ks)
        print("keystream-байтов: %d" % len(poss))
        print("первые:", [(p, "%02x" % ks[p]) for p in poss[:24]])
        # периодичность
        for lag in (4, 8, 10, 16, 20, 32, 64):
            same = sum(1 for p in poss if p + lag in ks and ks[p] == ks[p + lag])
            if same:
                print("   лаг %d: совпадений %d/%d" % (lag, same, len(poss)))
    return ks, runs


def main():
    path = sys.argv[1]
    conns = load(path)
    wid_a = b"\x00\x13\xce\xd1"
    wid_b = b"\x7b\x60\xe1\x30"
    ta = [c[1] for c in conns if c[0][0:4] == wid_a]
    tb = [c[1] for c in conns if c[0][0:4] == wid_b]
    print("соединений A=%d B=%d" % (len(ta), len(tb)))

    # 1. Поток клиента: зашифрован или нет?
    print("\n--- сырой хвост клиента как GNET ---")
    best, npkt, kinds = gnet_chain(ta[0][:4000])
    print("цепочка=%d пакетов=%d" % (best, npkt))
    print("первые пакеты:", [(p, t, s) for p, t, s in kinds[:8]])

    analyze_pair("клиентский хвост", ta, tb, wid_a, wid_b)

    # 2. Серверный поток
    sa = [c[2] for c in conns if c[0][0:4] == wid_a]
    sb = [c[2] for c in conns if c[0][0:4] == wid_b]
    print("\n--- сервер: первые 90 байт ---")
    print(sa[0][:90].hex(" "))
    analyze_pair("серверный поток", sa, sb, wid_a, wid_b)


if __name__ == "__main__":
    main()
