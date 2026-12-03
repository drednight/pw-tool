#!/usr/bin/env python3
"""Поиск следов логина: ident, challenge-строки, 03 41 — во всех потоках."""
import re
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402


def load(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        return {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    segs, _ = collect_pcap(path)
    return {k: reassemble_pcap(v)[1] for k, v in segs.items()}


ASCII = re.compile(rb"[\x20-\x7e]{6,}")


def main():
    for path in sys.argv[1:]:
        print("#" * 74)
        print("#", path)
        print("#" * 74)
        bd = load(path)
        for k in sorted(bd, key=lambda x: (x[3] != 29000, x[0], x[1])):
            buf = bd[k]
            if not buf:
                continue
            hits = []
            for m in ASCII.finditer(buf):
                s = m.group()
                if len(s) >= 8:
                    hits.append((m.start(), s))
            interesting = [(o, s) for o, s in hits
                           if b"30000263" in s or b"153909633" in s
                           or b":" in s or b"=" in s or b"login" in s.lower()
                           or b"pass" in s.lower()]
            if interesting:
                print("\n>>> %s:%d -> %s:%d  len=%d" % (k[0], k[1], k[2], k[3], len(buf)))
                for o, s in interesting[:40]:
                    print("    @%-8d %r" % (o, s[:120]))
            # отметим позиции 03 41 и 41 xx
            for pat in (b"\x03\x41", b"153909633"):
                i = buf.find(pat)
                if i >= 0:
                    print("    %r @%d : %r" % (pat, i, buf[i:i + 70]))


if __name__ == "__main__":
    main()
