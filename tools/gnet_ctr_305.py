#!/usr/bin/env python3
"""Гипотеза: счётчик в 30501 = счётчик последнего предшествующего запроса (30500 или 30503)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def parse_30501(body: bytes):
    if len(body) < 13 or be32(body, 0) != 0:
        return None
    count = body[12]
    p = 13
    recs = []
    for _ in range(count):
        if p + 5 > len(body):
            return None
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            return None
        recs.append((be32(body, p), ln, body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    if p != len(body):
        return None
    return be32(body, 4), be32(body, 8), recs


def run(tag: str, c2s_p: Path, s2c_p: Path) -> None:
    c2s = c2s_p.read_bytes()
    s2c = s2c_p.read_bytes()
    # хронологически: смешиваем c2s и s2c по времени появления
    reqs = []
    for o, k, b, l in packets(c2s):
        body = c2s[b : b + l]
        if k == 30500:
            reqs.append((o, 30500, be32(body, 0)))
        elif k == 30503:
            reqs.append((o, 30503, be32(body, 12)))
    ans = []
    for o, k, b, l in packets(s2c):
        if k == 30501:
            p = parse_30501(s2c[b : b + l])
            if p:
                ans.append((o, p[0], p[1], p[2]))

    print("=" * 78)
    print(f"{tag}: запросов {len(reqs)}, ответов {len(ans)}")

    # для каждого ответа: последний запрос перед ним (по порядку в потоке)
    ok_last = 0
    ok_any = 0
    mism = []
    for i, (ao, ctr, sess, recs) in enumerate(ans):
        prev = [r for r in reqs if r[0] <= ao] if False else None
        # c2s и s2c — разные потоки; порядок между ними определяется только
        # по номеру пакета, поэтому сравним по ПАРНОМУ ИНДЕКСУ (i-й ответ ~ i-й запрос)
        if i < len(reqs):
            r = reqs[i]
            if r[2] == ctr:
                ok_last += 1
            else:
                mism.append((i, r[0], r[1], r[2], ctr))
    print(f"  счётчик ответа == счётчик запроса с тем же индексом: {ok_last}/{len(ans)}")
    for m in mism[:20]:
        print(f"    #{m[0]}: запрос idx {m[1]} тип={m[2]} ctr={m[3]} ≠ ответ ctr={m[4]}")

    # сколько счётчиков ответа вообще встречаются среди счётчиков запросов
    req_ctrs = {r[2] for r in reqs}
    n = sum(1 for _, ctr, _, _ in ans if ctr in req_ctrs)
    print(f"  счётчик ответа встречается среди счётчиков запросов: {n}/{len(ans)}")

    # для 18 «поздних»: счётчик ответа = счётчик какого запроса 30503?
    req3 = [(o, be32(c2s, b + 12)) for o, k, b, l in packets(c2s) if k == 30503]
    req3_ctrs = {c for _, c in req3}
    m2 = sum(1 for _, ctr, _, _ in ans if ctr in req3_ctrs)
    print(f"  счётчик ответа встречается среди счётчиков 30503: {m2}/{len(ans)}")


def main() -> None:
    run(
        "2026-12-04_14-13-26",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/c2s.bin",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/s2c.bin",
    )
    run("examples/session", ROOT / "examples/session/c2s.bin", ROOT / "examples/session/s2c.bin")


if __name__ == "__main__":
    main()
