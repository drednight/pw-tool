#!/usr/bin/env python3
"""Границы сообщений по TCP-сегментам (PSH): токенное соединение и эталон."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def dump(path, label, want=None, limit=12):
    segs, _ = collect(path)
    print("=== %s ===" % label)
    for k in sorted(segs.keys()):
        a, ap, b, bp = k
        if want and (ap, bp) not in want:
            continue
        chunks, buf, _ = reassemble(segs[k])
        print("-- %s:%d -> %s:%d  посылок=%d  всего=%d" % (a, ap, b, bp, len(chunks), len(buf)))
        for seq, pl in chunks[:limit]:
            print("   seq=%-10d len=%-6d %s%s" % (seq, len(pl), pl[:48].hex(" "),
                                                    "..." if len(pl) > 48 else ""))
        if len(chunks) > limit:
            print("   ... ещё %d посылок" % (len(chunks) - limit))


if __name__ == "__main__":
    cur = sys.argv[1]
    segs = dump(cur, "текущая запись", want={(29000, 57460), (57460, 29000)}, limit=8)
    print()
    dump("/home/user/pw-tool/examples/session/capture_1795785005.pcap", "эталон", limit=8)
