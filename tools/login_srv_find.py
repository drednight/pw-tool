#!/usr/bin/env python3
"""Ищем в capture1.pcapng обмен с сервером входа (не 29000): там рождается resp.

Ищем пакет `03 41 09 153909633 ...` и вообще любые потоки, где есть
идентификатор аккаунта.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402

PATH = "examples/capture1.pcapng"
PAT = b"153909633"


def main():
    segs = pcapng_streams.collect(PATH)
    hits = []
    for key, ss in segs.items():
        buf = pcapng_streams.reassemble(ss)
        if not buf:
            continue
        i = buf.find(PAT)
        if i >= 0:
            hits.append((key, buf, i))
    print("потоков с идентификатором: %d" % len(hits))
    for key, buf, i in hits:
        print("\n=== %s:%d -> %s:%d  байт=%d  ident@%d" % (key[0], key[1], key[2], key[3], len(buf), i))
        lo = max(0, i - 32)
        print("   ...%s" % buf[lo:i + 160].hex(" "))
        print("   ascii: %r" % buf[lo:i + 160])


if __name__ == "__main__":
    main()
