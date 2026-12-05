#!/usr/bin/env python3
"""Перебор вариантов разбора серверного потока: какой даёт s2c.bin из репозитория."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect  # noqa: E402
from mppc_ref import decode  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

CAP = "examples/session/capture_1795785005.pcap"
KEY_S = bytes.fromhex("d89b0349436a60096639f9f8d38242c8")
MAX_OFF = 8511


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(b ^ s[si + sj & 0xFF])
    return bytes(out)


def bits_of(blob):
    out = []
    for byte in blob:
        for i in range(7, -1, -1):
            out.append((byte >> i) & 1)
    return out


def decode_bits(bits, spans, hist=None, align_eob=True, reset_hist_on_eob=False):
    """Разбор по участкам: каждый участок начинается с границы байта."""
    if hist is None:
        hist = bytearray()
    out = bytearray()
    blocks = 0
    bad = 0
    nbits = len(bits)
    for (start, end) in spans:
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
                pos = (p + 7) // 8 * 8 if align_eob else p
                if reset_hist_on_eob:
                    hist.clear()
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


def chain(buf):
    p = 0
    n = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        e = q2 + size
        if e > len(buf) or t > 0x000FFFFF:
            break
        p = e
        n += 1
    return n, p


def main():
    segs, _ = collect(CAP)
    srv = None
    for key, ss in sorted(segs.items()):
        if key[1] == 29000 and len(ss) > 100:
            srv = ss
    data = sorted([s for s in srv if s[2]], key=lambda s: s[0])
    base = data[0][0]
    blob = bytearray()
    seg_bounds = []
    for seq, flags, payload, ts in data:
        s = seq - base
        seg_bounds.append((len(blob), len(blob) + len(payload)))
        blob += payload
    ref = open("examples/session/s2c.bin", "rb").read()
    print("s2c.bin: %d байт" % len(ref))
    for off in range(78, 90):
        enc = bytes(blob[off:])
        plain = rc4(KEY_S, enc)
        try:
            out, toks, bl = decode(plain)
        except Exception as e:
            print("сдвиг RC4 %3d: исключение %s" % (off, e))
            continue
        cn, cp = chain(out)
        mark = " <== РАВНО s2c.bin" if out == ref else (
            "  (совпадение префикса)" if out[:2000] == ref[:2000] else "")
        print("сдвиг RC4 %3d: распаковано %6d, блоков %3d, цепочка %3d/%d%s"
              % (off, len(out), len(bl), cn, cp, mark))
    print()
    # вариант: разбор по TCP-сегментам
    enc = bytes(blob[82:])
    plain = rc4(KEY_S, enc)
    bits = bits_of(plain)
    spans = [(a - 82, b - 82) for (a, b) in seg_bounds if b > 82]
    spans[0] = (0, spans[0][1])
    for align in (True, False):
        out, blocks, bad = decode_bits(bits, spans, align_eob=align)
        cn, cp = chain(out)
        mark = " <== РАВНО s2c.bin" if out == ref else ""
        print("по TCP-сегментам (align_eob=%s): %6d байт, блоков %3d, bad %d, цепочка %3d/%d%s"
              % (align, len(out), blocks, bad, cn, cp, mark))


if __name__ == "__main__":
    main()
