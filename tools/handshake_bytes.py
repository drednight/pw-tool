#!/usr/bin/env python3
"""Полные байты начала соединений: клиентское рукопожатие и приветствие сервера.

Нужно, чтобы сравнить версию протокола эталона и записи побайтно.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402


def build(segs):
    data = sorted([s for s in segs if s[2]], key=lambda s: s[0])
    if not data:
        return b""
    base = data[0][0]
    buf = bytearray()
    for seq, flags, payload, ts in data:
        s = seq - base
        if s > len(buf):
            buf.extend(b"\x00" * (s - len(buf)))
        skip = max(0, len(buf) - s)
        if skip < len(payload):
            buf.extend(payload[skip:])
    return bytes(buf)


def main():
    for path in sys.argv[1:]:
        print("=========== %s" % path)
        segs, _ = collect(path)
        conns = {}
        for (a, ap, b, bp), ss in segs.items():
            conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
        items = []
        for dirs in conns.values():
            for (ip, port) in dirs:
                if port != 29000:
                    items.append((dirs, (ip, port)))
                    break

        def size_of(item):
            dirs, cp = item
            return len(build(dirs[cp])) if cp in dirs else 0

        items.sort(key=size_of, reverse=True)
        for dirs, cp in items[:2]:
            sp = next(p for p in dirs if p != cp)
            print("  соединение %s:%d <-> %s:%d" % (cp[0], cp[1], sp[0], sp[1]))
            if cp in dirs:
                b = build(dirs[cp])
                print("  клиент первые %d байт:" % min(160, len(b)))
                for i in range(0, min(160, len(b)), 16):
                    row = b[i : i + 16]
                    print(
                        "    %04x  %-47s  %s"
                        % (
                            i,
                            " ".join("%02x" % x for x in row),
                            "".join(chr(x) if 32 <= x < 127 else "." for x in row),
                        )
                    )
            if sp in dirs:
                b = build(dirs[sp])
                print("  сервер первые %d байт:" % min(160, len(b)))
                for i in range(0, min(160, len(b)), 16):
                    row = b[i : i + 16]
                    print(
                        "    %04x  %-47s  %s"
                        % (
                            i,
                            " ".join("%02x" % x for x in row),
                            "".join(chr(x) if 32 <= x < 127 else "." for x in row),
                        )
                    )


if __name__ == "__main__":
    main()
