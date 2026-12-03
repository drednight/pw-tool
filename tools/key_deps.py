#!/usr/bin/env python3
"""Определить, от чего зависит ключ шифрования в токенном режиме.

Сравниваются соединения с одинаковым шифротекстом в начале хвоста:
если шифротексты совпадают, то совпадает и ключевой поток, значит ключ
одинаков. По совпавшим парам видно, какие величины (WID, srand, сервер)
в ключ НЕ входят.

Ключевой поток первых байт восстанавливается, если известен открытый
текст: в эталоне клиентский поток начинается с GNET `02 12 10`.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    by_dir = {}
    for key, ss in segs.items():
        by_dir[key] = reassemble(ss)[1]

    items = []
    for (a, ap, b, bp), cli in by_dir.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        srv = by_dir.get((b, bp, a, ap), b"")
        body = cli[3:49]
        items.append(
            {
                "cp": (a, ap),
                "sp": (b, bp),
                "wid": body[0:4],
                "body": body,
                "srand": srv[65:81],
                "hellorand": srv[11:19],
                "tail": cli[49:],
            }
        )

    print("всего токенных соединений: %d" % len(items))
    for it in items:
        print(
            "  %s:%d -> %s:%d  WID=%s  srand=%s  хвост[0:8]=%s"
            % (
                it["cp"][0], it["cp"][1], it["sp"][0], it["sp"][1],
                it["wid"].hex(), it["srand"].hex(), it["tail"][0:8].hex(" "),
            )
        )

    # Кластеры по совпадению первых N байт шифротекста.
    print("\n=== кластеры по совпадению шифротекста ===")
    for n in (8, 16, 97, 193):
        clusters = {}
        for it in items:
            clusters.setdefault(it["tail"][:n], []).append(it)
        multi = {k: v for k, v in clusters.items() if len(v) > 1}
        print("  префикс %3d: групп с >1 соединением: %d" % (n, len(multi)))
        for k, v in list(multi.items())[:6]:
            wids = set(x["wid"] for x in v)
            srands = set(x["srand"] for x in v)
            servers = set(x["sp"] for x in v)
            print(
                "    %s... -> %d соединений; WID-различных %d, srand-различных %d, серверов %d"
                % (k[:6].hex(" "), len(v), len(wids), len(srands), len(servers))
            )
            for x in v:
                print(
                    "        %s:%d -> %s:%d  srand=%s"
                    % (x["cp"][0], x["cp"][1], x["sp"][0], x["sp"][1], x["srand"].hex())
                )


if __name__ == "__main__":
    main()
