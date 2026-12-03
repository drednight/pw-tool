#!/usr/bin/env python3
"""32-байтный блок в теле 0x451: склеиваем перекрытия, ищем общую последовательность.

Если блоки — окна одной общей последовательности (ключ сессии аккаунта),
то перекрытия склеят её целиком.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    blobs = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 49 or cli[0] != 0x84:
            continue
        body = cli[3:49]
        wid = body[0:4]
        grp = "A" if wid == WID_A else ("B" if wid == WID_B else "?")
        blob = body[14:46]
        blobs.append((grp, ap, wid, body[8:14], blob))
    print("соединений: %d" % len(blobs))
    for grp, ap, wid, mid, blob in sorted(blobs, key=lambda x: x[1]):
        print("  %s %5d wid=%s mid=%s blob=%s" % (grp, ap, wid.hex(), mid.hex(), blob.hex(" ")))

    # --- склейка: ищем максимальные перекрытия между блоками
    seqs = [b[4] for b in blobs]
    # алгоритм: накапливаем суперстроку, каждый новый блок вставляем/добавляем
    super_s = b""
    placed = []
    for s in seqs:
        if not super_s:
            super_s = s
            placed.append(0)
            continue
        best = None
        # перекрытие: суффикс super_s == префикс s
        for k in range(min(len(super_s), len(s)), 3, -1):
            if super_s[-k:] == s[:k]:
                best = ("suffix", k)
                break
        if best is None:
            for k in range(min(len(super_s), len(s)), 3, -1):
                if super_s[:k] == s[-k:]:
                    best = ("prefix", k)
                    break
        if best is None:
            super_s += s
            placed.append(-1)
        elif best[0] == "suffix":
            super_s += s[best[1]:]
            placed.append(best[1])
        else:
            super_s = s + super_s
            placed.append(-best[1])
    print("\nсуперстрока (%d байт): %s" % (len(super_s), super_s.hex(" ")))

    # --- ищем, не совпадает ли кусок суперстроки с RC4-ключом от известных данных
    print("\nсовпадения с ASCII-токеном / магией:")
    tok = bytes.fromhex("30000263f56a71582569bb6cfe69bb6d0e")
    for name, v in (("tokbin", tok), ("magic", bytes.fromhex("092c7981"))):
        i = super_s.find(v)
        print("   %s: %s" % (name, i))


if __name__ == "__main__":
    main()
