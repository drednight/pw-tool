#!/usr/bin/env python3
"""Перекрытия TCP-сегментов и их влияние на склейку потока."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect  # noqa: E402


def overlaps(segments):
    """Вернуть список (seq_начало, seq_конец, размер_перекрытия) и сумму дублей."""
    data = sorted([s for s in segments if s[2]], key=lambda s: s[0])
    if not data:
        return [], 0
    base = data[0][0]
    end = 0
    out = []
    total = 0
    for seq, flags, payload, ts in data:
        s = seq - base
        e = s + len(payload)
        if s < end:
            ov = min(e, end) - s
            out.append((seq, e + base, ov, payload[:ov]))
            total += ov
        end = max(end, e)
    return out, total


def main():
    for path in sys.argv[1:]:
        print("=== %s ===" % path)
        segs, _ = collect(path)
        for key, ss in sorted(segs.items()):
            ovs, total = overlaps(ss)
            if not ovs:
                continue
            data = [s for s in ss if s[2]]
            nbytes = sum(len(s[2]) for s in data)
            print("  %s:%d -> %s:%d: сегментов %d, байт %d, перекрытий %d, дублей %d"
                  % (key[0], key[1], key[2], key[3], len(data), nbytes, len(ovs), total))
            for (seq, end, ov, head) in ovs[:6]:
                same = ""
                print("     seq=%d..%d дубль %d байт: %s" % (
                    seq, end, ov, head[:16].hex(' ')))


if __name__ == "__main__":
    main()
