#!/usr/bin/env python3
"""Пересчитать `.provenance` под новый (правильный) поток s2c.bin.

Смещения в файле происхождения — это байты в потоке. Поток сменился
(старый был собран с мусором), поэтому смещения надо перенести: значение
ищем в новом потоке по окружающему контексту, а пакет, внутри которого оно
находится, считаем заново по цепочке GNET.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from regen_fixture import gnet_chain, packet_containing  # noqa: E402

ROOT = os.path.dirname(HERE)
SESS = os.path.join(ROOT, "examples", "session")
TAB = os.path.join(SESS, "таблицы")
OLD = "/tmp/s2c_old.bin"


def find_new(old, new, off, length):
    """Новое смещение значения: по контексту вокруг старого смещения."""
    for win in (48, 96, 192, 384):
        start = max(0, off - win)
        end = min(len(old), off + length + win)
        ctx = old[start:end]
        if not ctx:
            continue
        hits = []
        pos = new.find(ctx)
        while pos >= 0:
            hits.append(pos)
            if len(hits) > 4:
                break
            pos = new.find(ctx, pos + 1)
        if len(hits) == 1:
            return hits[0] + (off - start)
    # Контекст не уникален — ищем хотя бы само значение рядом.
    val = old[off:off + max(1, length)]
    if val:
        hits = []
        pos = new.find(val)
        while pos >= 0:
            hits.append(pos)
            if len(hits) > 64:
                break
            pos = new.find(val, pos + 1)
        if hits:
            best = min(hits, key=lambda p: abs(p - off))
            return best
    return None


def main():
    old = open(OLD, "rb").read()
    new = open(os.path.join(SESS, "s2c.bin"), "rb").read()
    pkts = gnet_chain(new)
    print("новый поток: %d байт, цепочка GNET: %d пакетов" % (len(new), len(pkts)))
    total = 0
    bad = 0
    for name in ("clan.provenance", "guilds.provenance"):
        path = os.path.join(TAB, name)
        out = []
        for raw in open(path, encoding="utf-8").read().splitlines():
            if "=" in raw and raw.split("=", 1)[0] in ("поля", "поток", "строк"):
                out.append(raw)
                continue
            if not raw.strip():
                out.append(raw)
                continue
            parts = raw.split(";")
            newparts = []
            for part in parts:
                bits = part.split(":")
                if len(bits) != 4:
                    newparts.append(part)
                    continue
                off = int(bits[0])
                length = int(bits[1])
                total += 1
                noff = find_new(old, new, off, length)
                if noff is None:
                    bad += 1
                    newparts.append("%d:%d:%s:%s" % (off, length, bits[2], bits[3]))
                    continue
                pid, poff = packet_containing(pkts, noff)
                newparts.append("%d:%d:%d:%d" % (noff, length, pid, poff))
            out.append(";".join(newparts))
        open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
        print("%s: перезаписан" % name)
    print("ячеек: %d, не перенесено: %d" % (total, bad))


if __name__ == "__main__":
    main()
