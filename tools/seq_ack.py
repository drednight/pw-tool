#!/usr/bin/env python3
"""Сколько байт потеряно в каждом направлении (по ACK)."""
import sys
from collections import defaultdict

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import read_pcap, strip_link, parse_ip, parse_tcp  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def main():
    linktype, pkts = read_pcap(P)
    segs = defaultdict(list)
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
        segs[(src, sport, dst, dport)].append((seq, ack, flags, len(payload), ts))
    # найти пары соединений
    pairs = defaultdict(dict)
    for k, v in segs.items():
        a, ap, b, bp = k
        pairs[(a, ap, b, bp)] = v
    for key in sorted(pairs, key=lambda k: (k[2], k[3])):
        a, ap, b, bp = key
        cli = segs.get(key, [])
        srv = segs.get((b, bp, a, ap), [])
        if not cli and not srv:
            continue
        cli_bytes = sum(s[3] for s in cli)
        srv_bytes = sum(s[3] for s in srv)
        # максимальный ack в направлении клиент->сервер говорит, сколько байт
        # сервер уже получил от клиента
        srv_ack_max = max([s[1] for s in srv] or [0])
        cli_ack_max = max([s[1] for s in cli] or [0])
        cli_first = min([s[0] for s in cli] or [0])
        srv_first = min([s[0] for s in srv] or [0])
        # оценка пропущенных байт: ack - (первый видимый seq) - видимые байты
        miss_cli = srv_ack_max - cli_first - cli_bytes if srv_ack_max else None
        miss_srv = cli_ack_max - srv_first - srv_bytes if cli_ack_max else None
        print("%s:%d -> %s:%d  клиент: видно %d, сервер: видно %d | "
              "пропущено клиент=%s сервер=%s"
              % (a, ap, b, bp, cli_bytes, srv_bytes, miss_cli, miss_srv))


if __name__ == "__main__":
    main()
