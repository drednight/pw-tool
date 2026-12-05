#!/usr/bin/env python3
"""Поиск формулы resp с учётом TCP-величин клиента (ISN, порт, время)."""
import hashlib
import hmac
import itertools
import struct
import sys
import time

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import read_pcap, strip_link, parse_ip, parse_tcp  # noqa: E402
from pcapng_streams import read_pcapng  # noqa: E402

TOK = b"#30000263f56a71582569bb6cfe69bb6d0ez"
IDENT = b"000000001"


def packets(path):
    return read_pcapng(path) if path.endswith(".pcapng") else read_pcap(path)


def tcp_facts(path, cport):
    """-> (isn, sport, dport, login_ts) для соединения клиента cport."""
    linktype, pkts = packets(path)
    isn = None
    login_ts = None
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
        if sport != cport:
            continue
        if flags & 0x02 and not payload:
            isn = seq
        if payload[:2] == b"\x03\x41" and login_ts is None:
            login_ts = ts
    return isn, cport, login_ts


def main():
    facts = {
        "S1": dict(path="examples/capture1.pcapng", cport=61230,
                   resp="351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830",
                   chal="87bafc762cae72a7", srand="6d18569c91080d029391f40066e4f4ce",
                   crand="b002ce4f8e3be8f500ff905fdc57fff2", srvid=0x2d),
        "S2": dict(path="examples/session/capture_1795785005.pcap", cport=55322,
                   resp="99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830",
                   chal="ad3a83a094c1348c", srand="db6f5b84c67442cf5414f2ffc13a9bc5",
                   crand="45225e23985d5490a76ab50a9e9c2106", srvid=0x33),
    }
    for name, f in facts.items():
        isn, port, ts = tcp_facts(f["path"], f["cport"])
        f["isn"] = isn
        f["port"] = port
        f["ts"] = ts
        print("%s: isn=%s port=%d ts=%s" % (name, isn, port, ts))

    def atoms(f):
        d = {}
        d["ident"] = IDENT
        d["chal"] = bytes.fromhex(f["chal"])
        d["chalhex"] = f["chal"].encode()
        d["srand"] = bytes.fromhex(f["srand"])
        d["crand"] = bytes.fromhex(f["crand"])
        d["tok"] = TOK
        d["isn"] = struct.pack(">I", f["isn"])
        d["isnle"] = struct.pack("<I", f["isn"])
        d["port"] = struct.pack(">H", f["port"])
        d["ts32"] = struct.pack(">I", int(f["ts"]) & 0xFFFFFFFF)
        d["ts32le"] = struct.pack("<I", int(f["ts"]) & 0xFFFFFFFF)
        d["ts64"] = struct.pack(">Q", int(f["ts"] * 1e6))
        d["srvid"] = bytes([f["srvid"]])
        d["tail"] = bytes.fromhex("16a8fa3a37363830")
        d["chal2"] = d["chal"] * 2
        d["srvid+chal"] = d["srvid"] + d["chal"]
        return d

    A = {k: atoms(v) for k, v in facts.items()}
    names = list(A["S1"])
    head1 = bytes.fromhex(facts["S1"]["resp"][:32])
    head2 = bytes.fromhex(facts["S2"]["resp"][:32])
    tail = bytes.fromhex("16a8fa3a37363830")

    print("\n=== MD5/иное от 1-3 атомов ===")
    hits = []
    for combo in itertools.product(names, repeat=3):
        for h in ("md5", "sha1", "sha256"):
            b1 = A["S1"][combo[0]] + A["S1"][combo[1]] + A["S1"][combo[2]]
            d = getattr(hashlib, h)(b1).digest()
            if d[:16] == head1:
                hits.append(("head", h, combo))
            if d[:8] == tail:
                hits.append(("tail", h, combo))
    for combo in itertools.product(names, repeat=2):
        for h in ("md5", "sha1", "sha256"):
            b1 = A["S1"][combo[0]] + A["S1"][combo[1]]
            d = getattr(hashlib, h)(b1).digest()
            if d[:16] == head1:
                hits.append(("head2", h, combo))
            if d[:8] == tail:
                hits.append(("tail2", h, combo))
        for h in ("md5", "sha1", "sha256"):
            for k, m in ((combo[0], combo[1]), (combo[1], combo[0])):
                d = hmac.new(A["S1"][k], A["S1"][m], getattr(hashlib, h)).digest()
                if d[:16] == head1:
                    hits.append(("headH", h, (k, m)))
                if d[:8] == tail:
                    hits.append(("tailH", h, (k, m)))
    for h in hits:
        print("  ", h)
    if not hits:
        print("   ничего")

    print("\n=== XOR-constancy (head XOR atom == const) ===")
    for n in names:
        x1 = bytes(a ^ b for a, b in zip(head1, A["S1"][n]))
        x2 = bytes(a ^ b for a, b in zip(head2, A["S2"][n]))
        if x1 == x2:
            print("   КОНСТАНТА", n, x1.hex())


if __name__ == "__main__":
    main()
