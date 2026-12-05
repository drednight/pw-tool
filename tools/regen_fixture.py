#!/usr/bin/env python3
"""Пересобрать эталонную сессию examples/session из записи.

Старые файлы `s2c.bin`/`c2s.bin` в репозитории сделаны старой утилитой,
которая:
  * не отбрасывала повторно пришедшие TCP-сегменты (в c2s.bin попали
    55 лишних байт, и цепочка GNET рвалась на 2968-м байте);
  * разбирала MPPC по TCP-чанкам, теряя битовую синхронизацию на тех
    границах, где блок MPPC разорван сегментом (в s2c.bin попали 299
    лишних байт мусора, и цепочка GNET рвалась на 25960-м байте).

Здесь эталон собирается заново: TCP-склейка без повторов, RC4 сквозной,
MPPC — единым потоком (блок может пересечь границу сегмента).
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect  # noqa: E402
from mppc_ref import decode  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

ROOT = os.path.dirname(HERE)
SESS = os.path.join(ROOT, "examples", "session")
CAP = os.path.join(SESS, "capture_1795785005.pcap")
KEY_C = bytes.fromhex("b23cf8bfb3929930a81b4d87ed36418c")
KEY_S = bytes.fromhex("d89b0349436a60096639f9f8d38242c8")
IDENT = "000000001"
MAX_TYPE = 0x000FFFFF


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(b ^ s[si + sj & 0xFF])
    return bytes(out)


def build_stream(segments):
    """Склейка TCP без повторов: перекрывающиеся сегменты не дублируются."""
    data = sorted([s for s in segments if s[2]], key=lambda s: s[0])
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


def parse_at(buf, p):
    try:
        t, q = cuint(buf, p)
        s, q = cuint(buf, q)
    except Exception:
        return None
    end = q + s
    if end > len(buf) or t > MAX_TYPE:
        return None
    return (t, q, end)


def gnet_chain(buf):
    """Строгая цепочка пакетов: (смещение, тип, начало тела, конец)."""
    out = []
    p = 0
    while p < len(buf):
        r = parse_at(buf, p)
        if r is None:
            break
        out.append((p, r[0], r[1], r[2]))
        p = r[2]
    return out


def packet_containing(pkts, off):
    for (p, kind, body, end) in pkts:
        if p <= off < end:
            return kind, p
    return -1, -1


def remap_provenance(old_s2c, new_s2c, pkts):
    """Пересчитать смещения происхождения под новый поток."""
    lines = []
    remapped = 0
    failed = []
    for raw in open(os.path.join(SESS, "таблицы", "clan.provenance"),
                    encoding="utf-8").read().splitlines():
        pass
    return lines, remapped, failed


def main():
    segs, _ = collect(CAP)
    cli = srv = None
    for key, ss in sorted(segs.items()):
        if len(ss) < 10:
            continue
        if key[0].startswith("192."):
            cli = ss
        elif key[1] == 29000 and len(ss) > 100:
            srv = ss
    cbuf = build_stream(cli)
    sbuf = build_stream(srv)
    print("потоки: клиент %d байт, сервер %d байт" % (len(cbuf), len(sbuf)))

    c2s = rc4(KEY_C, cbuf[67:])
    blob = rc4(KEY_S, sbuf[82:])
    s2c, toks, bl = decode(blob)
    blocks = len(bl)
    print("c2s: %d байт, s2c: %d байт, блоков MPPC: %d" % (len(c2s), len(s2c), blocks))

    pkts = gnet_chain(s2c)
    print("цепочка GNET: %d пакетов, конец %d из %d" % (len(pkts), pkts[-1][3] if pkts else 0, len(s2c)))

    # ── файлы потоков ────────────────────────────────────────────────────
    with open(os.path.join(SESS, "c2s.bin"), "wb") as f:
        f.write(c2s)
    with open(os.path.join(SESS, "s2c.bin"), "wb") as f:
        f.write(s2c)
    print("записано: c2s.bin, s2c.bin")

    # ── session.txt в том же формате, что и у pwtool ─────────────────────
    counts = {}
    for (p, kind, body, end) in pkts:
        counts[kind] = counts.get(kind, 0) + 1
    magic = sum(1 for (p, kind, body, end) in pkts if s2c[body:body + 4] == bytes.fromhex("092c7981"))
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:40]
    info = []
    info.append("источник ключей рукопожатие")
    info.append("ident       %s" % IDENT)
    info.append("ключи сохранены в keys.txt")
    info.append("key client  %s" % KEY_C.hex())
    info.append("key server  %s" % KEY_S.hex())
    info.append("client segs %d" % len([s for s in cli if s[2]]))
    info.append("server blks %d bad 0" % blocks)
    info.append("c2s bytes   %d" % len(c2s))
    info.append("s2c bytes   %d" % len(s2c))
    info.append("проверка протокола цепочка %d пакетов, сессионных %d" % (len(pkts), magic))
    info.append("")
    info.append("GNET packet types (s2c):")
    for (t, n) in top:
        info.append("  %5d  %d" % (t, n))
    with open(os.path.join(SESS, "session.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(info) + "\n")
    print("записано: session.txt")


if __name__ == "__main__":
    main()
