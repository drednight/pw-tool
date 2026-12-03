#!/usr/bin/env python3
"""Поиск сдвига между нашей расшифровкой и эталоном + границы блоков."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_variants import rc4  # noqa: E402
from mppc_trace import decode  # noqa: E402


def main():
    root = os.path.dirname(HERE)
    pcap = os.path.join(root, "examples/session/capture_1795785005.pcap")
    ref = open(os.path.join(root, "examples/session/s2c.bin"), "rb").read()
    segs, _ = collect(pcap)
    blob = None
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        blob = rc4(bytes.fromhex("0c0c7e601c02d03363089535b23464d3"), buf[82:])
        break

    out, toks, blocks = decode(blob)
    print("блоков: %d" % len(blocks))
    for bi, (b0, b1, m0, m1) in enumerate(blocks[:20]):
        print("  блок %d: сжато %d..%d (%d Б), выход %d..%d (%d Б)" % (
            bi, b0 // 8, b1 // 8, (b1 - b0) // 8, m0, m1, m1 - m0))

    # ищем сдвиг: ref[j - 24311] == out[24311]?
    tail = out[24311:24311 + 64]
    j = ref.find(tail)
    print("\nнаш хвост с 24311 найден в эталоне по смещению", j)
    if j >= 0:
        print("сдвиг =", j - 24311)

    # обратный поиск
    rtail = ref[24311:24311 + 64]
    k = out.find(rtail)
    print("эталонный хвост с 24311 найден в нашем по смещению", k)

    # перебор сдвигов: сколько байт совпадает
    best = []
    for d in range(-600, 601):
        if d == 0:
            continue
        n = 0
        for i in range(24311, min(len(out), len(ref) - d), 1):
            if out[i] == ref[i + d]:
                n += 1
            else:
                break
        if n > 32:
            best.append((n, d))
    best.sort(reverse=True)
    print("лучшие сдвиги (совпавших подряд байт, сдвиг):", best[:10])

    # статистика: совпадение байт в окне после расхождения
    same = sum(1 for a, b in zip(out[24311:], ref[24311:]) if a == b)
    print("совпадение байт после 24311: %d из %d (%.1f%%)" % (
        same, min(len(out), len(ref)) - 24311,
        100.0 * same / (min(len(out), len(ref)) - 24311)))


if __name__ == "__main__":
    main()
