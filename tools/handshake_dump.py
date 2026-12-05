#!/usr/bin/env python3
"""Разбор первых посылок соединений: сравнить рукопожатие эталона и записи."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def cuint(buf, p):
    if p >= len(buf):
        return None, p
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        if p + 1 >= len(buf):
            return None, p
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        if p + 3 >= len(buf):
            return None, p
        return int.from_bytes(bytes([b & 0x1F]) + buf[p + 1:p + 4], "big"), p + 4
    if p + 4 >= len(buf):
        return None, p
    return int.from_bytes(buf[p + 1:p + 5], "big"), p + 5


def parse_packets(buf, limit=12):
    """Разобрать поток на пакеты (тип, размер, тело)."""
    p = 0
    out = []
    while p < len(buf) and len(out) < limit:
        t, q = cuint(buf, p)
        if t is None:
            break
        s, q2 = cuint(buf, q)
        if s is None:
            break
        end = q2 + s
        if end > len(buf):
            out.append((t, s, None, p))
            break
        out.append((t, s, buf[q2:end], p))
        p = end
    return out


def show(name, buf, limit=12):
    print("\n### %s  (%d байт)" % (name, len(buf)))
    for i, (t, s, body, off) in enumerate(parse_packets(buf, limit)):
        if body is None:
            print("  [%d] off=%d type=%d size=%d  <неполный>" % (i, off, t, s))
            continue
        head = body[:40].hex(" ")
        txt = ""
        try:
            b = body.decode("utf-16-le", "ignore")
            if any(ch.isprintable() for ch in b):
                txt = " utf16=%r" % b[:24]
        except Exception:
            pass
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in body[:40])
        print("  [%d] off=%d type=%d size=%d  %s%s  |%s|" % (i, off, t, s, head, txt, asc))


def main():
    path = sys.argv[1]
    which = sys.argv[2] if len(sys.argv) > 2 else None
    segs, _ = collect(path)
    for key, ss in sorted(segs.items()):
        if key[1] == 29000:  # только серверные потоки
            continue
        chunks, buf, _ = reassemble(ss)
        label = "%s:%d -> %s:%d" % key
        if which and which not in label:
            continue
        show(label, buf[:400], 10)
        if which:
            break


if __name__ == "__main__":
    main()
