#!/usr/bin/env python3
"""Разведка plaintext через XOR между группами WID.

Если keystream общий, то ct_A ^ ct_B = pt_A ^ pt_B. В местах, где
plaintext содержит WID, разность даст WID_A ^ WID_B. Это позволяет найти
позиции WID в открытом тексте и построить оракул keystream.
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
    groups = {WID_A: [], WID_B: []}
    classic = None
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) >= 49 and cli[0] == 0x84:
            groups[cli[3:7]].append(cli[49:])
        else:
            classic = cli
    A, B = groups[WID_A], groups[WID_B]
    print("A: %d соединений, B: %d" % (len(A), len(B)))

    n = min(len(A[0]), len(B[0]), 200)
    diff = bytes(A[0][i] ^ B[0][i] for i in range(n))
    print("ct_A ^ ct_B = %s" % diff.hex(" "))
    xw = bytes(w ^ x for w, x in zip(WID_A, WID_B))
    print("WID_A ^ WID_B = %s" % xw.hex(" "))

    # Позиции, где разность равна сдвигу WID_A^WID_B
    print("\n=== позиции, где разность содержит WID_A^WID_B (сдвиг) ===")
    for s in range(0, 8):
        if n - s < 4:
            break
        hits = [i for i in range(s, n - 4)
                if diff[i:i + 4] == bytes(xw[(i - s) % 4] for _ in range(0)) or False]
    # проще: ищем 4-байтные окна, равные xw[j:j+4] (j=0 -> 4 bytes only)
    for j in range(4):
        pat = xw[j:j + 4]
        if len(pat) < 3:
            continue
        for i in range(n - len(pat) + 1):
            if diff[i:i + len(pat)] == pat:
                print("  diff[%d:%d] == WID_A^WID_B[%d:] (%s)" % (i, i + len(pat), j, pat.hex(" ")))

    # классика против токена
    print("\n=== classic ^ token_A (первые 64) ===")
    m = min(len(classic), len(A[0]), 64)
    d2 = bytes(classic[i] ^ A[0][i] for i in range(m))
    print("  %s" % d2.hex(" "))
    print("  (ожидание 02 12 10 ^ 46 05 WID_A = %s)" %
          bytes(x ^ y for x, y in zip(bytes.fromhex("021210") + bytes.fromhex("4605") + WID_A,
                                      bytes(6))).hex(" "))


if __name__ == "__main__":
    main()
