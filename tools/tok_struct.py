#!/usr/bin/env python3
"""Структурный разбор текущей записи: заголовки токенов, greeting сервера,
общий client-keystream и различие classic-flow."""
import sys
from collections import defaultdict

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

CUR = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"

TOKEN_MAGIC = b"\x84\x51\x2e"


def load():
    segs, _ = collect(CUR)
    out = {}
    for k, v in segs.items():
        out[k] = reassemble(v)[1]
    return out


def main():
    bd = load()
    # клиентские потоки: src = 192.168.0.19
    tokens = {}
    classic = None
    for k, buf in sorted(bd.items()):
        if k[0] != "192.168.0.19" or k[3] != 29000:
            continue
        if buf.startswith(TOKEN_MAGIC):
            tokens[k] = buf
        else:
            classic = (k, buf)
    print("token-соединений: %d" % len(tokens))

    print("\n--- заголовок токена (49 байт, открытый) ---")
    groups = defaultdict(list)
    for k, buf in sorted(tokens.items()):
        h = buf[:49]
        wid = h[3:7]
        mode = h[11:15]
        idlen = h[15:17]
        body = h[17:49]
        groups[(wid, mode)].append((k, body))
        print(" %s:%d -> %s:%d wid=%s mode=%s idlen=%s body=%s"
              % (k[0], k[1], k[2], k[3], wid.hex(), mode.hex(), idlen.hex(), body.hex()))
    print("\n--- группировка по (wid,mode) ---")
    for g, items in groups.items():
        bodies = [b for _, b in items]
        # общий суффикс
        n = 0
        while n < min(len(b) for b in bodies) and len(set(b[len(b) - 1 - n] for b in bodies)) == 1:
            n += 1
        print(" wid=%s mode=%s : %d шт, общий суффикс тела = %d байт: %s"
              % (g[0].hex(), g[1].hex(), len(items), n,
                 bodies[0][32 - n:].hex() if n else "-"))
        for k, b in items:
            print("     %s:%d body=%s" % (k[0], k[1], b.hex()))

    print("\n--- greeting сервера ---")
    for k, buf in sorted(bd.items()):
        if k[0] == "192.168.0.19" or k[3] != 29000:
            continue
        if not buf.startswith(b"\x01\x3c\x10"):
            continue
        pre = buf[:62]
        i = pre.find(b"#")
        ascii_part = pre[i:]
        print(" %s:%d -> %s:%d" % (k[0], k[1], k[2], k[3]))
        print("    байты 3..19 : %s" % pre[3:19].hex(" "))
        print("    ASCII[%d..]  : %r" % (i, ascii_part.decode("ascii", "replace")))
        print("    хвост до 62  : %s" % pre[pre.find(b"\x00\x00", i) + 2:62].hex(" "))
        print("    enc c 62..   : %s" % buf[62:80].hex(" "))

    print("\n--- classic-flow ---")
    if classic:
        k, buf = classic
        srv = bd.get((k[2], 29000, k[0], k[1]), b"")
        print(" client %s:%d -> %s:%d, %d байт" % (k[0], k[1], k[2], k[3], len(buf)))
        print("   первые 64: %s" % buf[:64].hex(" "))
        print(" server %d байт, первые 64: %s" % (len(srv), srv[:64].hex(" ")))
        j = srv.find(b"\x02\x12\x10")
        print("   srand @%d = %s" % (j, srv[j + 3:j + 19].hex()))
        print("   'GN' @%d" % srv.find(b"\x47\x4e"))

    print("\n--- общий client-keystream: общие суффиксы шифротекста ---")
    # для token-потоков: шифротекст = buf[49:]
    suffix = defaultdict(list)
    for k, buf in sorted(tokens.items()):
        suffix[len(buf)].append((k, buf[49:]))
    # ищем позицию, где шифротексты разных соединений совпадают
    n = min(len(c) for _, c in suffix[max(suffix, key=lambda x: len(suffix[x]))])
    print(" (сравнение по 8-байтовым окнам внутри общего суффикса)")


if __name__ == "__main__":
    main()
