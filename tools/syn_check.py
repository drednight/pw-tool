#!/usr/bin/env python3
"""Проверка: был ли захвачен SYN/начало соединения 60555 -> 92.38.244.102?

Если SYN отсутствует, то логин (`03 41 <ident> <resp>`) ушёл ДО начала
записи, и `resp` этой сессии физически отсутствует в файле.
"""
import struct
import sys

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def read_pcap(path):
    """-> список пакетов (ts, caplen, wirelen, data)."""
    out = []
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = gh[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian = "<"
        else:
            raise SystemExit("неизвестный magic %r" % magic)
        linktype = struct.unpack(endian + "I", gh[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            ts, us, caplen, wirelen = struct.unpack(endian + "IIII", ph)
            data = f.read(caplen)
            out.append((ts, us, data))
    return out, linktype


def parse_tcp(data):
    if len(data) < 34:
        return None
    # linktype 101 = LINKTYPE_RAW: начинается сразу с IPv4-заголовка
    ipoff = 0
    if data[0] >> 4 == 4:
        ipoff = 0
    elif len(data) > 14 and data[12:14] == b"\x08\x00":
        ipoff = 14
    else:
        return None
    if data[ipoff] >> 4 != 4:
        return None
    ihl = (data[ipoff] & 0x0F) * 4
    if data[ipoff + 9] != 6:
        return None
    src = ".".join(str(b) for b in data[ipoff + 12:ipoff + 16])
    dst = ".".join(str(b) for b in data[ipoff + 16:ipoff + 20])
    t = ipoff + ihl
    sport, dport = struct.unpack(">HH", data[t:t + 4])
    seq, ack = struct.unpack(">II", data[t + 4:t + 12])
    doff = (data[t + 12] >> 4) * 4
    flags = data[t + 13]
    payload = data[t + doff:]
    return src, sport, dst, dport, seq, ack, flags, payload


def main():
    pkts, lt = read_pcap(P)
    print("пакетов: %d, linktype=%d" % (len(pkts), lt))
    flows = {}
    order = []
    for ts, us, data in pkts:
        t = parse_tcp(data)
        if not t:
            continue
        src, sp, dst, dp, seq, ack, fl, pl = t
        key = (src, sp, dst, dp)
        if key not in flows:
            flows[key] = []
            order.append(key)
        flows[key].append((ts, us, seq, ack, fl, pl))
    print("\n=== SYN / SYN-ACK по соединениям (клиентские) ===")
    for key in order:
        src, sp, dst, dp = key
        if dp != 29000:
            continue
        ev = flows[key]
        syn = [e for e in ev if e[4] & 0x02 and not e[4] & 0x10]
        synack = [e for e in ev if e[4] & 0x12 == 0x12]
        first = ev[0]
        print("  %s:%d -> %s:%d" % (src, sp, dst, dp))
        print("     SYN: %d   SYN-ACK: %d   пакетов: %d" % (len(syn), len(synack), len(ev)))
        print("     первый пакет: ts=%d.%06d seq=%u ack=%u flags=%02x payload=%d"
              % (first[0], first[1], first[2], first[3], first[4], len(first[5])))
        if syn:
            s = syn[0]
            print("     SYN:      ts=%d.%06d seq=%u payload=%d" % (s[0], s[1], s[2], len(s[5])))
        else:
            print("     >>> SYN НЕТ: соединение началось до записи")
        d = [e for e in ev if e[5]]
        if d:
            dd = d[0]
            print("     первый payload: ts=%d.%06d seq=%u len=%d"
                  % (dd[0], dd[1], dd[2], len(dd[5])))
            if syn:
                print("     ожидаемый seq первого payload = ISN+1 = %u" % (syn[0][2] + 1))
    print("\n=== диапазон времени ===")
    print("  начало: %d.%06d   конец: %d.%06d"
          % (pkts[0][0], pkts[0][1], pkts[-1][0], pkts[-1][1]))


if __name__ == "__main__":
    main()
