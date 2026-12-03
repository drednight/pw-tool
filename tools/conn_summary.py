#!/usr/bin/env python3
"""Сводка по всем соединениям записи: открытые части и первые байты потоков."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    # Собираем по соединению (клиентский порт).
    conns = {}
    for key, ss in segs.items():
        src, sport, dst, dport = key
        if dport == 29000:
            port = sport
        elif sport == 29000:
            port = dport
        else:
            continue
        c = conns.setdefault(port, {"srv": None, "cli": None, "srvip": dst if dport == 29000 else src})
        chunks, buf, _ = reassemble(ss)
        if dport == 29000:
            c["cli"] = chunks
        else:
            c["srv"] = chunks
            c["srvip"] = src
    for port in sorted(conns):
        c = conns[port]
        cli = c["cli"] or []
        srv = c["srv"] or []
        tok = cli[0][1] if cli else b""
        hell = srv[0][1] if srv else b""
        print("### порт %d  сервер %s" % (port, c["srvip"]))
        print("  клиент[0] %2d: %s" % (len(tok), tok.hex(" ")))
        print("  клиент[1] %2d: %s" % (len(cli[1][1]) if len(cli) > 1 else 0,
                                      cli[1][1].hex(" ") if len(cli) > 1 else ""))
        print("  сервер[0] %2d: %s" % (len(hell), hell.hex(" ")))
        print("  сервер[1] %2d: %s" % (len(srv[1][1]) if len(srv) > 1 else 0,
                                      srv[1][1].hex(" ") if len(srv) > 1 else ""))
        print()


if __name__ == "__main__":
    main()
