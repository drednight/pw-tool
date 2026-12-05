#!/usr/bin/env python3
"""Оракул keystream и поиск ключа в открытых данных записи.

Идея: клиентский keystream общий для классического соединения и всех
токенных (это уже подтверждено). Значит, зная открытый текст токенного
клиента в известных позициях, получаем keystream в этих позициях.

Известные позиции:
  * пакет `46 05 <WID 4>` — начало потока токенного клиента;
  * сессионная магия `09 2c 79 81` — в теле пакетов `52 0c` каждые 14 байт
    (как в эталонной сессии).

Проверка согласованности: keystream, вычисленный по магии в токенном
соединении, должен дать ту же магию в классическом соединении.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

MAGIC = bytes.fromhex("092c7981")
WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")


def rc4_ks(key, n):
    s = list(range(256))
    j = 0
    kl = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % kl]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(s[si + sj & 0xFF])
    return bytes(out)


def hm(k, m):
    return hmac.new(k, m, hashlib.md5).digest()


def load(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    conns = {}
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000:
            continue
        conns[(a, ap, b, bp)] = (cli, bd.get((b, bp, a, ap), b""))
    return conns


def main():
    path = sys.argv[1]
    conns = load(path)
    classic = None
    tokens = []
    for k, (cli, srv) in conns.items():
        if len(cli) >= 49 and cli[0] == 0x84 and cli[1] == 0x51:
            tokens.append((k, cli, srv))
        elif len(cli) > 100:
            classic = (k, cli, srv)
    print("классическое: %s  токенных: %d" % (classic[0], len(tokens)))

    # keystream из начала потока: plaintext[0:6] = 46 05 <WID 4>
    k, cli, srv = tokens[0]
    wid = cli[3:7]
    ct = cli[49:]
    ks = {}
    for i in range(6):
        ks[i] = ct[i] ^ bytes([0x46, 0x05])[i] if i < 2 else ct[i] ^ wid[i - 2]
    print("ks[0:6] = %s" % bytes(ks[i] for i in range(6)).hex(" "))

    # Проверка классического соединения: pt[0:3] = 02 12 10
    kc, ccli, csrv = classic
    ok = all(ccli[i] ^ ks[i] == bytes.fromhex("021210")[i] for i in range(3))
    print("классический pt[0:3] = 02 12 10 ? %s" % ok)

    # Магия: ищем позиции, где ks даёт 09 2c 79 81 в токенном потоке
    print("\n=== поиск позиций магии (ks-проверка по 4 байтам) ===")
    for k, cli, srv in tokens[:4]:
        ct = cli[49:]
        n = min(len(ct), 600)
        hits = []
        for p in range(0, n - 4):
            # предполагаем, что в позиции p начинается магия
            cand = bytes(ct[p + i] ^ ks.get(p + i, 0) for i in range(4))
            if cand == MAGIC:
                hits.append(p)
        print("  %s:%d  позиции магии: %s" % (k[0], k[1], hits[:12]))


if __name__ == "__main__":
    main()
