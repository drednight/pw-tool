#!/usr/bin/env python3
"""Сравнение трёх сессий одного аккаунта: ident / resp / srand.

  * examples/capture1.pcapng              — 27.11, ключи c4ce19c2../cd9852bc..
  * examples/session/capture_1795785005.pcap — 27.11, ключи 4118a4c6../0c0c7e60..
  * PWtool/Записи/2026-12-02_20-04-58/запись.pcap — 02.12, текущая

Если resp у первых двух совпадает — resp постоянен для аккаунта, и ключ
текущей сессии вычислим. Если нет — он меняется при каждом входе.
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402


def streams(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        return {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    segs, _ = collect_pcap(path)
    return {k: reassemble_pcap(v)[1] for k, v in segs.items()}


def analyse(path, label):
    print("### %s" % label)
    bd = streams(path)
    out = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 13 or cli[0] != 0x03:
            continue
        l1 = cli[12]
        if l1 == 0 or 13 + l1 > len(cli):
            continue
        ident = cli[3:12]
        resp = cli[13:13 + l1]
        srv = bd.get((b, bp, a, ap), b"")
        i = srv.find(b"\x02\x12\x10")
        srand = srv[i + 3:i + 19] if i >= 0 and len(srv) >= i + 19 else b""
        out.append((ident, resp, srand, a, ap, b, bp, cli, srv))
        print("  %s:%d -> %s:%d" % (a, ap, b, bp))
        print("     ident = %r" % ident)
        print("     resp(%d) = %s" % (len(resp), resp))
        print("     srand = %s" % srand.hex())
    return out


def main():
    s1 = analyse("examples/capture1.pcapng", "capture1.pcapng (27.11)")
    s2 = analyse("examples/session/capture_1795785005.pcap", "эталон (27.11)")
    print("\n### сравнение resp")
    for (i1, r1, s1v, *_) in s1:
        for (i2, r2, s2v, *_) in s2:
            print("  resp1 = %s" % r1.decode(errors="replace"))
            print("  resp2 = %s" % r2.decode(errors="replace"))
            print("  равны? %s" % (r1 == r2))
            print("  общий префикс: %d байт" % next(
                (k for k in range(min(len(r1), len(r2))) if r1[k] != r2[k]), -1))
            # проверка ключей
            for nm, kc, ks in (("сессия1", "6c765cb7481213d677aeefddad1ab8ae", "a501dfca62cb4b1e25660bcbfe08915a"),
                               ("сессия2", "b23cf8bfb3929930a81b4d87ed36418c", "d89b0349436a60096639f9f8d38242c8")):
                k = hmac.new(i1, r1 + s1v, hashlib.md5).digest()
                k2 = hmac.new(i1, r2 + s2v, hashlib.md5).digest()
                print("  HMAC(ident,resp1+srand1) = %s  [%s: %s]"
                      % (k.hex(), nm, "СОВПАЛ" if k.hex() == kc else "нет"))
                print("  HMAC(ident,resp2+srand2) = %s  [%s: %s]"
                      % (k2.hex(), nm, "СОВПАЛ" if k2.hex() == kc else "нет"))


if __name__ == "__main__":
    main()
