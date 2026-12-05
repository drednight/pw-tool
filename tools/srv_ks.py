#!/usr/bin/env python3
"""Проверка: общий ли ключ у клиента и сервера (keystream один на оба потока).

Известные байты клиентского keystream: ks[2:6]=f363eb9a, ks[12:16]=5b58ae76,
ks[44:48]=19c5e025.

Серверный поток в токенном режиме: открытые 62 байта hello, затем открытый
пакет type 71 (78 байт) -> зашифрованная часть с offset 140.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
KS = {2: 0xf3, 3: 0x63, 4: 0xeb, 5: 0x9a,
      12: 0x5b, 13: 0x58, 14: 0xae, 15: 0x76,
      44: 0x19, 45: 0xc5, 46: 0xe0, 47: 0x25}
MAGIC = bytes.fromhex("092c7981")


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 49 or cli[0] != 0x84:
            continue
        if cli[3:7] != WID_A:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        print("соединение %s:%d -> %s:%d" % (a, ap, b, bp))
        for start in (62, 140):
            enc = srv[start:]
            print("\n  зашифрованная часть с offset %d:" % start)
            print("    ct[0:16] = %s" % enc[:16].hex(" "))
            # гипотеза: plaintext начинается как в эталонном s2c.bin: 04 1d + магия
            for hyp, label in ((b"\x04\x1d" + MAGIC, "04 1d + магия"),
                               (MAGIC, "магия"),
                               (b"\x04\x1d" + MAGIC + b"\x00\x06\xda\x45", "как в s2c.bin")):
                ks = bytes(c ^ p for c, p in zip(enc, hyp))
                ok = all(ks[p] == KS[p] for p in KS if p < len(ks))
                print("    %-18s -> ks=%s %s" % (label, ks[:12].hex(" "),
                                                 "СОВПАЛО" if ok else ""))
        return


if __name__ == "__main__":
    main()
