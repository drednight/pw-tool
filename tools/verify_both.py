#!/usr/bin/env python3
"""Метрики Rust `gnet::verify()` для эталона и нашей расшифровки."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import decode, reference_blob, reference_plain  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

MAX_TYPE = 0x000FFFFF
RESYNC = 64 * 1024
SESSION_MAGIC = bytes.fromhex("092c7981")
MIN_CHAIN = 16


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
    packets = []
    gaps = []
    covered = 0
    p = 0
    after_gap = True
    while p < len(buf):
        r = parse_at(buf, p)
        if r and (r[2] == len(buf) or after_gap or chain_ok(buf, r[2], 1)):
            t, q, end = r
            packets.append((p, t, q, end - q))
            covered += end - p
            p = end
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
    return packets, gaps, covered


def verify(buf):
    packets, gaps, covered = scan(buf)
    chain = 0
    cur = 0
    prev_end = None
    for (off, kind, body, ln) in packets:
        end = body + ln
        if prev_end is not None and prev_end == off:
            cur += 1
        else:
            cur = 1
        if cur > chain:
            chain = cur
        prev_end = end
    magic = sum(1 for (off, kind, body, ln) in packets
                if len(buf) >= body + 4 and buf[body:body + 4] == SESSION_MAGIC)
    return dict(packets=len(packets), chain=chain, magic=magic,
                covered=covered, total=len(buf), gaps=len(gaps),
                lost=sum(g[1] for g in gaps))


def main():
    blob = reference_blob()
    target = reference_plain()
    out, toks, blocks = decode(blob)
    for name, buf in (("эталон (examples/session/s2c.bin)", target),
                      ("наша непрерывная расшифровка", out)):
        v = verify(buf)
        real = v["magic"] > 0 and v["chain"] >= MIN_CHAIN
        print("%s:" % name)
        print("   байт %d, пакетов %d, цепочка %d, magic %d" % (
            v["total"], v["packets"], v["chain"], v["magic"]))
        print("   покрытие %.2f%%, участков потерь %d (%d байт)" % (
            100.0 * v["covered"] / v["total"], v["gaps"], v["lost"]))
        print("   is_real() = %s %s" % (
            real, "" if real else "  <-- НЕ ПРОХОДИТ проверку протокола!"))
        print()


if __name__ == "__main__":
    main()
