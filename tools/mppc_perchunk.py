#!/usr/bin/env python3
"""Модель «разбор по TCP-чанкам» — как делала Python-реализация.

Каждый TCP-чанк разбирается отдельно, начиная с границы байта; словарь
общий. Именно так получен эталон examples/session/s2c.bin.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_ref import reference_plain  # noqa: E402
from mppc_variants import rc4  # noqa: E402

MAX_OFF = 8511


def bits_of(blob):
    out = []
    for byte in blob:
        for i in range(7, -1, -1):
            out.append((byte >> i) & 1)
    return out


def decode_chunks(chunks):
    """Разбор по чанкам: каждый чанк — с границы байта."""
    hist = bytearray()
    out = bytearray()
    blocks = 0
    bad = 0
    blob = bytearray()
    spans = []
    for seq, data in chunks:
        spans.append((len(blob), len(blob) + len(data)))
        blob += data
    # зашифрованная часть — с 82-го байта; RC4 непрерывен через чанки
    enc = bytes(blob[82:])
    plain = rc4(bytes.fromhex("d89b0349436a60096639f9f8d38242c8"), enc)
    blob = bytearray(plain)
    spans = [(a - 82, b - 82) for (a, b) in spans if b > 82]
    bits = bits_of(blob)
    nbits = len(bits)

    for start, end in spans:
        pos = start * 8
        stop = end * 8
        while pos + 8 <= stop and pos + 16 <= nbits:
            if bits[pos] == 0:
                v = 0
                for i in range(7):
                    v = (v << 1) | bits[pos + 1 + i]
                hist.append(v)
                out.append(v)
                pos += 8
                continue
            if bits[pos + 1] == 0:
                v = 0
                for i in range(7):
                    v = (v << 1) | bits[pos + 2 + i]
                hist.append(0x80 | v)
                out.append(0x80 | v)
                pos += 9
                continue
            # ссылка
            if bits[pos + 2] == 1:
                if bits[pos + 3] == 1:
                    off = 0
                    for i in range(6):
                        off = (off << 1) | bits[pos + 4 + i]
                    p = pos + 10
                else:
                    off = 0
                    for i in range(8):
                        off = (off << 1) | bits[pos + 4 + i]
                    off += 64
                    p = pos + 12
            else:
                off = 0
                for i in range(13):
                    off = (off << 1) | bits[pos + 3 + i]
                off += 320
                p = pos + 16
            if off == 0:
                blocks += 1
                pos = (p + 7) // 8 * 8
                continue
            if bits[p] == 0:
                ln = 3
                p += 1
            else:
                k = 1
                while p + k < nbits and bits[p + k] == 1:
                    k += 1
                    if k > 20:
                        break
                v = 0
                for i in range(k + 1):
                    v = (v << 1) | bits[p + k + 1 + i]
                ln = (1 << (k + 1)) + v
                p += 2 * k + 2
            if off > len(hist) or off > MAX_OFF:
                bad += 1
                pos = (p // 8 + 1) * 8
                continue
            for _ in range(ln):
                b = hist[len(hist) - off]
                hist.append(b)
                out.append(b)
            pos = p
    return bytes(out), blocks, bad


def main():
    segs, _ = collect("examples/session/capture_1795785005.pcap")
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        break
    target = reference_plain()
    out, blocks, bad = decode_chunks(chunks)
    print("разбор по чанкам: %d байт, блоков %d, bad %d (эталон %d)" % (
        len(out), blocks, bad, len(target)))
    n = min(len(out), len(target))
    i = 0
    while i < n and out[i] == target[i]:
        i += 1
    print("совпадение с эталоном: %d байт из %d" % (i, len(target)))
    if out == target:
        print("*** ЭТАЛОН = РАЗБОР ПО ЧАНКАМ — ПОДТВЕРЖДЕНО ***")
    elif i < n:
        print("первое расхождение на %d: наш %s, эталон %s" % (
            i, out[i:i + 8].hex(" "), target[i:i + 8].hex(" ")))


if __name__ == "__main__":
    main()
