#!/usr/bin/env python3
"""Проверка TCP-последовательностей: были ли в записи пропущенные байты.

Если клиентский поток начинается с seq > isn+1, значит запись пропустила
начало соединения (например, открытый пакет логина с ident/resp).
"""
import sys
from collections import defaultdict

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import read_pcap, strip_link, parse_ip, parse_tcp  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
REF = "/home/user/pw-tool/examples/session/capture_1795785005.pcap"


def run(path, label):
    linktype, pkts = read_pcap(path)
    info = defaultdict(lambda: {"syn": None, "first": None, "synack": None, "last": None})
    for ts, raw in pkts:
        ip = strip_link(linktype, raw)
        if ip is None:
            continue
        p = parse_ip(ip)
        if p is None:
            continue
        src, dst, proto, body = p
        if proto != 6:
            continue
        t = parse_tcp(body)
        if not t:
            continue
        sport, dport, seq, ack, flags, payload = t
        key = (src, sport, dst, dport)
        d = info[key]
        if flags & 0x02 and flags & 0x10:
            d["synack"] = (seq, ack)
        elif flags & 0x02:
            d["syn"] = (seq, payload)
        if payload:
            if d["first"] is None:
                d["first"] = (seq, len(payload), ts)
            d["last"] = (seq, len(payload), ts)
    print("### %s" % label)
    for key in sorted(info, key=lambda k: (k[2], k[3], k[1])):
        d = info[key]
        if d["syn"] is None and d["first"] is None:
            continue
        gap = None
        base = None
        if d["syn"] is not None:
            base = d["syn"][0] + 1
        elif d["synack"] is not None:
            base = d["synack"][0] + 1
        if base is not None and d["first"] is not None:
            gap = d["first"][0] - base
        print("  %s:%d -> %s:%d  syn=%s first_seq=%s gap=%s"
              % (key[0], key[1], key[2], key[3],
                 d["syn"][0] if d["syn"] else (d["synack"][0] if d["synack"] else "-"),
                 d["first"][0] if d["first"] else "-", gap))


if __name__ == "__main__":
    run(P, "ТЕКУЩАЯ ЗАПИСЬ")
    run(REF, "ЭТАЛОН")
