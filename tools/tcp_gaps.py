#!/usr/bin/env python3
"""Проверка непрерывности TCP-потоков в pcap: пропуски и перекрытия.

Показывает для каждого направления соединения, где в последовательных
номерах есть дыры (потерянные сегменты) или перекрытия (дубли).
"""
import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect  # noqa: E402


def analyze(pcap, only=None):
    segs, _ = collect(pcap)
    print("соединений: %d" % len(segs))
    for key, ss in sorted(segs.items()):
        # key = (src, sport, dst, dport), ss = список (seq, flags, payload, ts)
        dirs = defaultdict(list)
        for s in ss:
            dirs[key].append(s)
        for dkey, lst in sorted(dirs.items()):
            lst = [s for s in lst if s[2]]
            lst.sort(key=lambda s: s[0])
            gaps = []
            overlap = 0
            end = None
            for s in lst:
                seq, flags, payload, ts = s
                if end is None:
                    end = seq + len(payload)
                    continue
                if seq > end:
                    gaps.append((end, seq, seq - end))
                    end = seq + len(payload)
                elif seq + len(payload) > end:
                    overlap += seq + len(payload) - end
                    end = seq + len(payload)
            n = len(lst)
            total = sum(len(s[2]) for s in lst)
            tag = ""
            if gaps:
                tag = " ПРОБЕЛЫ:%d" % len(gaps)
            if overlap:
                tag += " ПЕРЕКРЫТИЕ:%d" % overlap
            print("  %s:%d -> %s:%d  сегм=%d байт=%d%s" % (
                dkey[0], dkey[1], dkey[2], dkey[3], n, total, tag))
            for g in gaps[:8]:
                print("      дыра seq %d..%d (%d байт)" % (g[0], g[1], g[2]))


if __name__ == "__main__":
    root = os.path.dirname(HERE)
    pcap = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        root, "examples/session/capture_1795785005.pcap")
    analyze(pcap)
