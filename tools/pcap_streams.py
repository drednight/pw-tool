#!/usr/bin/env python3
"""Разбор pcap: TCP-потоки по соединениям, без внешних зависимостей.

Нужен, чтобы смотреть на запись глазами: какие соединения, что в них лежит,
где начинается шифрованная часть. Поддерживает linktype 1 (Ethernet),
101 (RAW/IP) и 113 (Linux cooked).

    python3 tools/pcap_streams.py PWtool/Записи/.../запись.pcap
    python3 tools/pcap_streams.py --conn 192.168.0.19:50482-92.38.244.101:29000 файл.pcap
"""
import argparse
import struct
import sys
from collections import defaultdict

LINK_ETHERNET = 1
LINK_RAW = 101
LINK_LINUX_SLL = 113


def read_pcap(path):
    """Вернуть (linktype, список пакетов). Пакет — (ts, payload_bytes)."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise SystemExit("файл слишком короткий")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise SystemExit("неизвестный формат pcap: %s" % magic.hex())
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    pkts = []
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if off + incl > len(data):
            break
        payload = data[off:off + incl]
        off += incl
        ts = ts_sec + (ts_usec / 1e9 if nano else ts_usec / 1e6)
        pkts.append((ts, payload))
    return linktype, pkts


def strip_link(linktype, pkt):
    """Снять канальный заголовок, вернуть IP-пакет или None."""
    if linktype == LINK_ETHERNET:
        if len(pkt) < 14:
            return None
        etype = struct.unpack(">H", pkt[12:14])[0]
        off = 14
        while etype in (0x8100, 0x88A8) and len(pkt) >= off + 4:
            etype = struct.unpack(">H", pkt[off + 2:off + 4])[0]
            off += 4
        if etype != 0x0800:
            return None
        return pkt[off:]
    if linktype == LINK_RAW:
        if not pkt:
            return None
        v = pkt[0] >> 4
        if v == 4:
            return pkt
        if v == 6:
            return None
        return None
    if linktype == LINK_LINUX_SLL:
        if len(pkt) < 16:
            return None
        if struct.unpack(">H", pkt[14:16])[0] != 0x0800:
            return None
        return pkt[16:]
    return None


def parse_ip(pkt):
    """Вернуть (src, dst, proto, payload) или None."""
    if len(pkt) < 20:
        return None
    vihl = pkt[0]
    if vihl >> 4 != 4:
        return None
    ihl = (vihl & 0xF) * 4
    if len(pkt) < ihl:
        return None
    total = struct.unpack(">H", pkt[2:4])[0]
    if total and total < ihl:
        return None
    proto = pkt[9]
    src = ".".join(str(b) for b in pkt[12:16])
    dst = ".".join(str(b) for b in pkt[16:20])
    body = pkt[ihl:total] if total else pkt[ihl:]
    return src, dst, proto, body


def parse_tcp(body):
    """Вернуть (sport, dport, seq, ack, flags, payload) или None."""
    if len(body) < 20:
        return None
    sport, dport = struct.unpack(">HH", body[:4])
    seq, ack = struct.unpack(">II", body[4:12])
    off = (body[12] >> 4) * 4
    if off < 20 or len(body) < off:
        return None
    flags = body[13]
    payload = body[off:]
    return sport, dport, seq, ack, flags, payload


def collect(path):
    """Собрать потоки: ключ соединения -> список сегментов по направлениям."""
    linktype, pkts = read_pcap(path)
    segs = defaultdict(list)
    stats = defaultdict(int)
    for ts, raw in pkts:
        ip = strip_link(linktype, raw)
        if ip is None:
            stats["non_ip"] += 1
            continue
        p = parse_ip(ip)
        if p is None:
            stats["bad_ip"] += 1
            continue
        src, dst, proto, body = p
        if proto == 6:
            t = parse_tcp(body)
            if t is None:
                stats["bad_tcp"] += 1
                continue
            sport, dport, seq, ack, flags, payload = t
            key = (src, sport, dst, dport)
            segs[key].append((seq, flags, payload, ts))
            stats["tcp"] += 1
        elif proto == 17:
            stats["udp"] += 1
        else:
            stats["proto_%d" % proto] += 1
    return segs, stats


def reassemble(segments):
    """Склеить сегменты в поток и список «посылок» (по флагу PSH)."""
    # Базовый seq — первая посылка с данными: SYN занимает один номер
    # seq, поэтому опорой служит не он.
    data_segs = [s for s in segments if s[2]]
    if not data_segs:
        return [], b"", 0.0
    segments = sorted(data_segs, key=lambda s: s[0])
    base = segments[0][0]
    buf = bytearray()
    ends = {}
    last_ts = 0.0
    for seq, flags, payload, ts in segments:
        if seq + len(payload) <= base:
            continue
        if seq > base + len(buf):
            buf.extend(b"\x00" * (seq - base - len(buf)))
        skip = max(0, base + len(buf) - seq)
        if skip < len(payload):
            buf.extend(payload[skip:])
        last_ts = ts
        if flags & 0x08:
            ends[len(buf)] = ts
    chunks = []
    prev = 0
    for e in sorted(ends):
        if e > prev:
            chunks.append((base + prev, bytes(buf[prev:e])))
            prev = e
    if prev < len(buf):
        chunks.append((base + prev, bytes(buf[prev:])))
    return chunks, bytes(buf), last_ts


def hexs(b, n=32):
    s = b[:n].hex(" ")
    return s + (" ..." if len(b) > n else "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--conn", help="фильтр вида src:port-dst:port")
    ap.add_argument("--limit", type=int, default=6, help="сколько посылок показать")
    ap.add_argument("--bytes", type=int, default=64, help="сколько байт печатать")
    ap.add_argument("--summary", action="store_true", help="только сводка")
    args = ap.parse_args()

    segs, stats = collect(args.pcap)
    print("пакетов: TCP %d, non-IP %d, прочее %d"
          % (stats["tcp"], stats.get("non_ip", 0),
             sum(v for k, v in stats.items() if k.startswith("proto_"))))
    print("соединений: %d" % len(segs))
    if args.summary:
        for key, ss in sorted(segs.items()):
            chunks, buf, _ = reassemble(ss)
            print("  %s:%d -> %s:%d  посылок %d  байт %d"
                  % (key[0], key[1], key[2], key[3], len(chunks), len(buf)))
        return

    for key, ss in sorted(segs.items(), key=lambda kv: -len(reassemble(kv[1])[1])):
        if args.conn:
            want = "%s:%d-%s:%d" % key
            if want != args.conn and args.conn not in want:
                continue
        chunks, buf, ts = reassemble(ss)
        print("\n=== %s:%d -> %s:%d  байт %d, посылок %d ==="
              % (key[0], key[1], key[2], key[3], len(buf), len(chunks)))
        for i, (seq, c) in enumerate(chunks[:args.limit]):
            print("  [%d] seq=%d len=%d  %s" % (i, seq, len(c), hexs(c, args.bytes)))


if __name__ == "__main__":
    main()
