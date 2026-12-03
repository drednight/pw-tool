#!/usr/bin/env python3
"""Все соединения текущей записи: порты, первые байты, наличие токена."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    print("соединений в pcap: %d" % len(bd))
    rows = []
    for (a, ap, b, bp) in bd:
        cli = bd.get((a, ap, b, bp), b"")
        srv = bd.get((b, bp, a, ap), b"")
        tok = cli[:2] == b"\x84\x51"
        rows.append((len(cli) + len(srv), a, ap, b, bp, tok, cli, srv))
    rows.sort(reverse=True)
    for tot, a, ap, b, bp, tok, cli, srv in rows:
        if tot == 0:
            continue
        print(
            "%s:%d -> %s:%d  байт cli=%d srv=%d токен=%s"
            % (
                ".".join(str(x) for x in a.split(".")),
                ap,
                ".".join(str(x) for x in b.split(".")),
                bp,
                len(cli),
                len(srv),
                "ДА" if tok else "нет",
            )
        )
        if not tok and cli:
            print("   cli[:64]: %s" % cli[:64].hex(" "))
            print("   srv[:64]: %s" % srv[:64].hex(" "))


if __name__ == "__main__":
    main()
