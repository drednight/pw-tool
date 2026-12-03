#!/usr/bin/env python3
"""Дамп сырых потоков текущей записи и эталонной сессии (первые байты).

Цель — увидеть открытые (незашифрованные) участки и сравнить их структуру.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
REF = "/home/user/pw-tool/examples/session/capture_1795785005.pcap"


def hexs(b, n):
    s = b[:n].hex(" ")
    return s + (" ..." if len(b) > n else "")


def dump(path, label, only=None):
    print("#" * 78)
    print("#", label, path)
    print("#" * 78)
    segs, stats = collect(path)
    for key, ss in sorted(segs.items()):
        chunks, buf, ts = reassemble(ss)
        if not buf:
            continue
        if only and only not in ("%s:%d-%s:%d" % key):
            continue
        print("\n=== %s:%d -> %s:%d  байт=%d посылок=%d ==="
              % (key[0], key[1], key[2], key[3], len(buf), len(chunks)))
        print("  client->server первые 200:")
        print("   ", hexs(buf, 200))
        print("  ascii:", repr(buf[:120]))


def dump_dir(path, label):
    """То же, но с разделением по направлениям."""
    print("#" * 78)
    print("#", label, path, "— по направлениям")
    print("#" * 78)
    segs, stats = collect(path)
    dirs = {}
    for key, ss in sorted(segs.items()):
        chunks, buf, ts = reassemble(ss)
        if not buf:
            continue
        dirs[key] = buf
    for key, buf in dirs.items():
        print("\n=== %s:%d -> %s:%d  байт=%d ===" % (key[0], key[1], key[2], key[3], len(buf)))
        print("   ", hexs(buf, 220))
        print("   ascii:", repr(buf[:160]))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "ref":
        dump_dir(REF, "ЭТАЛОН")
    else:
        dump_dir(P, "ТЕКУЩАЯ ЗАПИСЬ")
