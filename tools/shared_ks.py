#!/usr/bin/env python3
"""Строгая проверка: общий ли keystream у классического соединения 60555->.102
и у токенных соединений; плюс серверный оракул для key_s.

Классическое соединение: клиентский ct начинается с шифра, plaintext[0:3] =
`02 12 10` (пакет kind 2, size 18, тело[0]=0x10 — как в эталонной сессии).
Токенное соединение: plaintext[0:2] = `46 05` (kind 70, size 5), далее WID.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")


def runs(x, y, minlen=4):
    """Общие подряд идущие участки двух последовательностей."""
    out = []
    i = 0
    while i < min(len(x), len(y)):
        if x[i] == y[i]:
            j = i
            while j < min(len(x), len(y)) and x[j] == y[j]:
                j += 1
            if j - i >= minlen:
                out.append((i, j - i))
            i = j
        else:
            i += 1
    return out


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    classic_cli = None
    classic_srv = None
    tok = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        if len(cli) >= 49 and cli[0] == 0x84:
            tok.append((cli[3:7], cli[49:], srv, ap, bp))
        elif ap == 60555:
            classic_cli = cli
            classic_srv = srv
    print("классическое соединение: клиент %d, сервер %d" % (len(classic_cli), len(classic_srv)))
    print("  клиент[0:16] = %s" % classic_cli[:16].hex(" "))
    print("  сервер[0:24] = %s" % classic_srv[:24].hex(" "))

    for wid, ct, srv, ap, bp in tok[:4]:
        print("\nтокенное %s:%d -> %s:%d" % (bd and ap, ap, bp, len(ct)))
        r = runs(classic_cli, ct, 4)
        print("  общие прогоны с классическим клиентом (>=4): %s" % r[:10])
        # XOR первых байт
        print("  xor[0:8] = %s" % bytes(classic_cli[i] ^ ct[i] for i in range(8)).hex(" "))
        print("  ожидание 02 12 10 ^ 46 05 %02x%02x%02x = %s"
              % (wid[0], wid[1], wid[2],
                 bytes(classic_cli[i] ^ ct[i] for i in range(3)).hex(" ")))

    # серверный оракул для .102: зашифрованная часть с offset 98
    print("\nсервер .102: открытое `02 12 10 <srand>` (20) + type71 (78) -> шифр с 98")
    enc = classic_srv[98:]
    print("  enc[0:16] = %s" % enc[:16].hex(" "))
    for hyp, label in ((b"\x04\x1d\x09\x2c\x79\x81", "04 1d + магия"),
                       (b"\x09\x2c\x79\x81", "магия"),
                       (b"\x04\x1d", "04 1d")):
        ks = bytes(c ^ p for c, p in zip(enc, hyp))
        print("    %-16s -> ks=%s" % (label, ks.hex(" ")))
    # сервер токенного соединения: hello 62 + type71 78 -> шифр с 140
    wid, ct, srv, ap, bp = tok[0]
    enc2 = srv[140:]
    print("\nсервер токенного %d: шифр с 140: %s" % (ap, enc2[:16].hex(" ")))
    for hyp, label in ((b"\x04\x1d\x09\x2c\x79\x81", "04 1d + магия"),
                       (b"\x09\x2c\x79\x81", "магия")):
        ks = bytes(c ^ p for c, p in zip(enc2, hyp))
        print("    %-16s -> ks=%s" % (label, ks.hex(" ")))


if __name__ == "__main__":
    main()
