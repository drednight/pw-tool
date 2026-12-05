#!/usr/bin/env python3
"""Чтение pcapng (SHB/IDB/EPB/SPB) и сбор TCP-потоков — как pcap_streams.py,
но для формата pcapng.
"""
import struct
import sys
from collections import defaultdict

LINK_ETHERNET = 1
LINK_RAW = 101
LINK_LINUX_SLL = 113


def read_pcapng(path):
    """Вернуть (linktype, [(ts, payload_bytes)])."""
    data = open(path, "rb").read()
    off = 0
    linktypes = []
    pkts = []
    endian = "<"
    while off + 12 <= len(data):
        btype, blen = struct.unpack(endian + "II", data[off:off + 8])
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8:off + blen - 4]
        if btype == 0x0A0D0D0A:  # SHB
            magic = struct.unpack(endian + "I", body[:4])[0]
            if magic == 0x1A2B3C4D:
                endian = "<"
            elif magic == 0x4D3C2B1A:
                endian = ">"
            # linktype в IDB
        elif btype == 0x00000001:  # IDB
            linktypes.append(struct.unpack(endian + "H", body[:2])[0])
        elif btype == 0x00000006:  # EPB
            iface, ts_hi, ts_lo, cap, orig = struct.unpack(endian + "IIIII", body[:20])
            ts = ((ts_hi << 32) | ts_lo) / 1e6
            pkt = body[20:20 + cap]
            pkts.append((ts, pkt))
        elif btype == 0x00000003:  # SPB
            pkt = body[:]
            pkts.append((0.0, pkt))
        off += blen
    linktype = linktypes[0] if linktypes else LINK_ETHERNET
    return linktype, pkts


def strip_link(linktype, pkt):
    if linktype == LINK_ETHERNET:
        if len(pkt) < 14:
            return None
        etype = struct.unpack(">H", pkt[12:14])[0]
        o = 14
        while etype in (0x8100, 0x88A8) and len(pkt) >= o + 4:
            etype = struct.unpack(">H", pkt[o + 2:o + 4])[0]
            o += 4
        if etype != 0x0800:
            return None
        return pkt[o:]
    if linktype == LINK_RAW:
        if pkt and pkt[0] >> 4 == 4:
            return pkt
        return None
    if linktype == LINK_LINUX_SLL:
        if len(pkt) < 16:
            return None
        if struct.unpack(">H", pkt[14:16])[0] != 0x0800:
            return None
        return pkt[16:]
    return None


def parse_ip(pkt):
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
    if len(body) < 20:
        return None
    sport, dport = struct.unpack(">HH", body[:4])
    seq, ack = struct.unpack(">II", body[4:12])
    off = (body[12] >> 4) * 4
    if off < 20 or len(body) < off:
        return None
    return sport, dport, seq, ack, body[13], body[off:]


def collect(path):
    linktype, pkts = read_pcapng(path)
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
        if t is None:
            continue
        sport, dport, seq, ack, flags, payload = t
        segs[(src, sport, dst, dport)].append((seq, flags, payload, ts))
    return segs


def reassemble(segments):
    data = [s for s in segments if s[2]]
    if not data:
        return b""
    data.sort(key=lambda s: s[0])
    base = data[0][0]
    buf = bytearray()
    for seq, flags, payload, ts in data:
        s = seq - base
        if s > len(buf):
            buf.extend(b"\x00" * (s - len(buf)))
        skip = max(0, len(buf) - s)
        if skip < len(payload):
            buf.extend(payload[skip:])
    return bytes(buf)


def main():
    path = sys.argv[1]
    segs = collect(path)
    print("направлений: %d" % len(segs))
    for key, ss in sorted(segs.items()):
        buf = reassemble(ss)
        print("%s:%d -> %s:%d  байт=%d  начало=%s"
              % (key[0], key[1], key[2], key[3], len(buf), buf[:24].hex(" ")))


if __name__ == "__main__":
    main()
