#!/usr/bin/env python3
"""Факты о текущей записи: SYN-флаги, type-71 пакеты, 0x451 тела, общие байты.

Цель — понять, что в записи есть, чего нет (например, classic login `03 41`)
и несут ли соединения общий материал сессии (type 71).
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    flags = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
        flags[k] = set()
        for seq, fl, pl, ts in ss:
            flags[k].add(fl & 0x3f)
    conns = {}
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        conns.setdefault((a, ap, b, bp), {})["cli"] = cli
        conns[(a, ap, b, bp)]["srv"] = bd.get((b, bp, a, ap), b"")
        conns[(a, ap, b, bp)]["fl"] = flags.get((b, bp, a, ap), set())

    print("=== SYN/FIN по соединениям (направление сервер->клиент) ===")
    for k, d in sorted(conns.items(), key=lambda kv: kv[0][1]):
        fl = d["fl"]
        print("  %s:%d -> %s:%d   флаги=%s" % (k[0], k[1], k[2], k[3], sorted(fl)))

    print()
    print("=== type 71: тело пакета во всех соединениях ===")
    bodies = {}
    for k, d in sorted(conns.items(), key=lambda kv: kv[0][1]):
        srv = d["srv"]
        # ищем в открытой части сервера: kind 0x47, size 0x4e
        i = srv.find(b"\x47\x4e")
        if i < 0:
            print("  %s:%d -> %s:%d  type71 не найден" % k)
            continue
        size = srv[i + 1]
        body = srv[i + 2:i + 2 + size]
        bodies[k] = body
        print("  %s:%d -> %s:%d  off=%d size=%d  %s" % (k[0], k[1], k[2], k[3], i, size,
                                                        body.hex(" ")))
    # попарное сравнение
    keys = list(bodies)
    print()
    print("=== совпадения тел type 71 (первое различие) ===")
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            a, b = bodies[keys[i]], bodies[keys[j]]
            n = min(len(a), len(b))
            same = 0
            while same < n and a[same] == b[same]:
                same += 1
            print("  %s:%d vs %s:%d : общих %d из %d" % (keys[i][1], keys[j][1], same, n))


if __name__ == "__main__":
    main()
