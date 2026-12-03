#!/usr/bin/env python3
"""Решающий тест: plaintext токенного режима = структура эталонного c2s.bin.

Факты:
  * keystream статический (XOR-разность между WID-группами ровно = XOR WID);
  * позиции WID в plaintext текущей записи: 2, 12, 44, 48, 90, 101, 142, 153,
    169, 178, 185 — ровно позиции WID в эталонном c2s.bin минус 76.

Значит plaintext текущего хвоста структурно совпадает с c2s.bin[76:].
Отсюда keystream = ct XOR ref[76:]. Проверка: расшифровка ДРУГИМ соединением
(группы B) обязана дать те же пакеты GNET с WID группы B, а цепочка пакетов
должна быть длинной.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")
REF = open("/home/user/pw-tool/examples/session/c2s.bin", "rb").read()


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return int.from_bytes(bytes([b & 0x1F]) + buf[p + 1:p + 4], "big"), p + 4
    return int.from_bytes(buf[p + 1:p + 5], "big"), p + 5


def gnet_scan(buf):
    p = 0
    chain = 0
    best = 0
    npkt = 0
    kinds = []
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        if size < 0 or size > 100000 or q2 + size > len(buf) or t > 0x000FFFFF:
            break
        kinds.append((p, t, size))
        npkt += 1
        chain += 1
        best = max(best, chain)
        p = q2 + size
    return best, npkt, kinds


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    conns = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        conns.append((cli[3:49], cli[49:], bd.get((b, bp, a, ap), b"")))
    ta = [c[1] for c in conns if c[0][0:4] == WID_A]
    tb = [c[1] for c in conns if c[0][0:4] == WID_B]
    ct_a, ct_b = ta[0], tb[0]

    # Позиции WID в эталоне.
    ref_wid = [i for i in range(len(REF) - 3) if REF[i:i + 4] == WID_B]
    print("позиции WID в эталоне:", ref_wid[:16])
    print("=> кандидатные сдвиги:", [w - 2 for w in ref_wid[:12]])

    best = None
    for off in range(60, 100):
        n = min(len(ct_a), len(ct_b), len(REF) - off)
        if n < 300:
            continue
        ks = bytes(ct_a[i] ^ REF[off + i] for i in range(n))
        pt_b = bytes(ct_b[i] ^ ks[i] for i in range(n))
        # Проверка: WID группы B должен стоять на местах WID эталона.
        hits = sum(1 for w in ref_wid if off <= w < off + n and pt_b[w - off:w - off + 4] == WID_B)
        tot = sum(1 for w in ref_wid if off <= w < off + n)
        chain, npkt, _ = gnet_scan(pt_b)
        if best is None or (hits, chain) > (best[0], best[1]):
            best = (hits, chain, off, n, tot, npkt)
        if hits and chain > 20:
            print(
                "сдвиг %d: WID %d/%d, цепочка GNET=%d, пакетов=%d"
                % (off, hits, tot, chain, npkt)
            )
    hits, chain, off, n, tot, npkt = best
    print(
        "\nлучший сдвиг %d: WID %d/%d, цепочка=%d, пакетов=%d"
        % (off, hits, tot, chain, npkt)
    )

    # Подробный разбор при лучшем сдвиге.
    ks = bytes(ct_a[i] ^ REF[off + i] for i in range(n))
    pt_b = bytes(ct_b[i] ^ ks[i] for i in range(n))
    chain, npkt, kinds = gnet_scan(pt_b)
    print("\nпервые пакеты расшифровки (группа B):")
    for p, t, s in kinds[:12]:
        print(
            "   off=%5d kind=%-6d size=%-5d body=%s"
            % (p, t, s, pt_b[p + 2:p + 2 + min(s, 12)].hex(" "))
        )
    print("\nэталон для сравнения:")
    for p, t, s in [(p, t, s) for p, t, s in gnet_scan(REF[off:off + n])[2][:12]]:
        print(
            "   off=%5d kind=%-6d size=%-5d body=%s"
            % (p, t, s, REF[off + p + 2:off + p + 2 + min(s, 12)].hex(" "))
        )
    print("\nрасшифровка группы B, первые 64: %s" % pt_b[:64].hex(" "))
    print("эталон c2s[76:140]:                   %s" % REF[off:off + 64].hex(" "))


if __name__ == "__main__":
    main()
