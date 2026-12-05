#!/usr/bin/env python3
"""Сверка нашего разбора MPPC с эталоном на уровне битовых позиций.

Для каждого токена нашего разбора ищется позиция в битовом потоке, на
которой эталонные байты начинаются с того же места вывода. Расхождение
позиций = расхождение формата.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import decode, reference_blob, reference_plain  # noqa: E402
from mppc_guided import Bits, tokens_at  # noqa: E402


def main():
    blob = reference_blob()
    target = reference_plain()
    out, toks, blocks = decode(blob)
    br = Bits(blob)

    # наши позиции: отображение позиция_выхода -> начальный бит токена
    ours = {}
    for t in toks:
        ours.setdefault(t[1], t[-1])

    bad = []
    checked = 0
    for t in toks:
        op, startbit = t[1], t[-1]
        if op > 24360:
            break
        checked += 1
        cands = [p for p in range(max(0, startbit - 40), startbit + 40)
                 if tokens_at(br, p, target, op)]
        if startbit not in cands:
            bad.append((op, startbit, cands))
    print("проверено токенов: %d, расхождений: %d" % (checked, len(bad)))
    for op, sb, cands in bad[:10]:
        print("  выход %d: наш бит %d, подходящие для эталона: %s" % (op, sb, cands))


if __name__ == "__main__":
    main()
