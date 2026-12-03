#!/usr/bin/env python3
"""Сравнение покрытия GNET: эталон против нашей расшифровки."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import decode, reference_blob, reference_plain  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

MAX_TYPE = 0x000FFFFF
RESYNC = 64 * 1024


def parse_at(buf, p):
    try:
        t, q = cuint(buf, p)
        s, q = cuint(buf, q)
    except IndexError:
        return None
    end = q + s
    if end > len(buf) or t > MAX_TYPE:
        return None
    return (t, q, end)


def chain_ok(buf, p, n):
    cur = p
    for _ in range(n):
        r = parse_at(buf, cur)
        if r is None:
            return False
        cur = r[2]
    return True


def scan(buf):
    p = 0
    packets = 0
    covered = 0
    gaps = []
    after_gap = True
    while p < len(buf):
        r = parse_at(buf, p)
        if r and (r[2] == len(buf) or after_gap or chain_ok(buf, r[2], 1)):
            packets += 1
            covered += r[2] - p
            p = r[2]
            after_gap = False
            continue
        limit = min(p + RESYNC, len(buf))
        q = p + 1
        found = None
        while q < limit:
            if chain_ok(buf, q, 2):
                found = q
                break
            q += 1
        end = max(found if found is not None else limit, p + 1)
        gaps.append((p, end - p))
        p = end
        after_gap = True
    return packets, covered, gaps


def main():
    blob = reference_blob()
    target = reference_plain()
    out, toks, blocks = decode(blob)
    for name, buf in (("эталон", target), ("наш", out)):
        pk, cov, gaps = scan(buf)
        lost = sum(g[1] for g in gaps)
        print("%s: %d байт, пакетов %d, покрыто %d (%.1f%%), потерь %d (%.1f%%)" % (
            name, len(buf), pk, cov, 100.0 * cov / len(buf), lost, 100.0 * lost / len(buf)))
        if gaps:
            print("   первые потери:", gaps[:6])
            print("   всего участков потерь:", len(gaps))


if __name__ == "__main__":
    main()
