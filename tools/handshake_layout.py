#!/usr/bin/env python3
"""Сверка структуры рукопожатия: эталон против текущей записи.

Печатаются:
  * первые 96 байт серверного потока в обоих случаях;
  * границы TCP-посылок клиента (где начинается шифрование);
  * первые 80 байт клиентского потока в обоих случаях.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def hexs(b, n=96):
    return " ".join("%02x" % x for x in b[:n])


def show(label, buf, n=96):
    print("  %s (%d байт):" % (label, len(buf)))
    for i in range(0, min(n, len(buf)), 16):
        row = buf[i : i + 16]
        print(
            "    %04x  %-47s  %s"
            % (
                i,
                " ".join("%02x" % x for x in row),
                "".join(chr(x) if 32 <= x < 127 else "." for x in row),
            )
        )


def client_of(path, want_token):
    segs, _ = collect(path)
    best = None
    for (a, ap, b, bp), ss in segs.items():
        if ap == 29000 or bp != 29000:
            continue
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100:
            continue
        if want_token and not (buf[0] == 0x84 and buf[1] == 0x51):
            continue
        if not want_token and buf[0] != 0x03:
            continue
        best = (chunks, buf)
    return best


def server_of(path):
    segs, _ = collect(path)
    best = None
    for (a, ap, b, bp), ss in segs.items():
        if ap != 29000:
            continue
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100:
            continue
        if best is None or len(buf) > len(best[1]):
            best = (chunks, buf)
    return best


def main():
    cur_path = sys.argv[1]
    print("=== ЭТАЛОН ===")
    rc, rbuf = client_of("examples/session/capture_1795785005.pcap", False)
    rs, sbuf = server_of("examples/session/capture_1795785005.pcap")
    show("клиент", rbuf)
    print("  клиентские посылки:")
    for i, (seq, c) in enumerate(rc[:4]):
        print("    [%d] len=%-6d %s" % (i, len(c), hexs(c, 48)))
    show("сервер", sbuf)
    print("  серверные посылки:")
    for i, (seq, c) in enumerate(rs[:4]):
        print("    [%d] len=%-6d %s" % (i, len(c), hexs(c, 48)))

    print("\n=== ТЕКУЩАЯ ЗАПИСЬ ===")
    cc, cbuf = client_of(cur_path, True)
    cs, sbuf2 = server_of(cur_path)
    show("клиент", cbuf)
    print("  клиентские посылки:")
    for i, (seq, c) in enumerate(cc[:4]):
        print("    [%d] len=%-6d %s" % (i, len(c), hexs(c, 48)))
    show("сервер", sbuf2)
    print("  серверные посылки:")
    for i, (seq, c) in enumerate(cs[:4]):
        print("    [%d] len=%-6d %s" % (i, len(c), hexs(c, 48)))


if __name__ == "__main__":
    main()
