#!/usr/bin/env python3
"""Независимая проверка присланного разбора записи.

Берёт `запись.pcap`, сам (на Python, без Rust) находит пакет входа `03 41`,
считает ключи сессии, расшифровывает поток RC4 + MPPC и сравнивает результат
байт в байт с присланными `s2c.bin` / `c2s.bin`.

Это независимая от production-кода проверка: если обе реализации дают одни и
те же байты, разбор верен.

    python3 tools/verify_capture.py PWtool/Записи/<папка>
"""
import hashlib
import os
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import resp_try as R  # noqa: E402
from pcap_streams import collect, reassemble  # noqa: E402


def main():
    d = sys.argv[1]
    pcap = os.path.join(d, "запись.pcap")
    segs, _ = collect(pcap)
    bd = {k: reassemble(v)[1] for k, v in segs.items()}

    # --- ищем соединение с пакетом входа ---
    login = None
    for k in sorted(bd):
        if k[3] != 29000 or k[1] == 29000:
            continue
        b = bd[k]
        if len(b) > 4 and b[0] == 0x03 and b[1] == 0x41:
            l_id = b[2]
            at = 3 + l_id
            l_resp = b[at]
            login = {
                "conn": k,
                "ident": b[3:at],
                "resp": b[at + 1:at + 1 + l_resp],
                "cli": b,
                "srv": bd.get((k[2], 29000, k[0], k[1]), b""),
            }
            break
    if not login:
        print("пакет входа `03 41` не найден")
        return 1

    ident = login["ident"]
    resp = login["resp"]
    cli = login["cli"]
    srv = login["srv"]
    print("соединение      : %s:%d -> %s" % (login["conn"][0], login["conn"][1], login["conn"][2]))
    print("ident           : %s" % ident.decode())
    print("resp            : %s" % resp.decode())
    print("хвост resp      : %s" % resp[32:].decode())

    # --- srand из открытой `02 12 10` сервера ---
    sb = srv
    n = R.hello_len(sb) or 0
    if len(sb) >= n + 20 and sb[n:n + 3] == b"\x02\x12\x10":
        srand = sb[n + 3:n + 19]
        srand_off = n
    else:
        j = sb.find(b"\x02\x12\x10")
        srand = sb[j + 3:j + 19]
        srand_off = j
    print("srand           : %s (смещение %d)" % (srand.hex(), srand_off))

    import hashlib
    import hmac
    key_c = hmac.new(ident, resp + srand, hashlib.md5).digest()

    # --- клиентский поток ---
    cpre = R.client_prefix(cli)
    cpt = R.rc4(key_c, cli[cpre:])
    print("открытая часть  : %d байт" % cpre)
    print("клиент (начало) : %s" % cpt[:20].hex(" "))
    if cpt[:3] != b"\x02\x12\x10":
        print("ОШИБКА: клиент не начинается с `02 12 10`")
        return 1
    crand = cpt[3:19]
    print("crand           : %s" % crand.hex())
    chain_c, magic_c = R.gnet_chain(cpt)
    print("цепочка GNET (клиент): %d пакетов, сессионных %d" % (chain_c, magic_c))

    key_s = hmac.new(ident, resp + crand, hashlib.md5).digest()
    print("key_c           : %s" % key_c.hex())
    print("key_s           : %s" % key_s.hex())

    # --- серверный поток ---
    spre = R.server_prefix(srv)
    spt = R.rc4(key_s, srv[spre:])
    plain, blocks, bad = R.mppc_decode(spt)
    chain_s, magic_s = R.gnet_chain(plain)
    print("открытая часть  : %d байт" % spre)
    print("MPPC            : блоков %d, сбоев %d, распакованно %d байт" % (blocks, bad, len(plain)))
    print("цепочка GNET (сервер): %d пакетов, сессионных %d" % (chain_s, magic_s))

    # --- сравнение с присланными файлами ---
    ok = True
    for name, mine in (("s2c.bin", plain), ("c2s.bin", cpt)):
        p = os.path.join(d, name)
        if not os.path.exists(p):
            print("%-8s: нет файла для сравнения" % name)
            continue
        ref = open(p, "rb").read()
        same = ref == mine
        print("%-8s: %s  прислан %d байт (md5 %s) / мой %d байт (md5 %s)"
              % (name, "СОВПАДАЕТ БАЙТ В БАЙТ" if same else "РАЗЛИЧАЕТСЯ",
                 len(ref), hashlib.md5(ref).hexdigest()[:12],
                 len(mine), hashlib.md5(mine).hexdigest()[:12]))
        if not same:
            ok = False
            for i, (a, b) in enumerate(zip(ref, mine)):
                if a != b:
                    print("    первое расхождение на байте %d: %02x != %02x" % (i, a, b))
                    break
    print()
    print("ИТОГ:", "разбор подтверждён независимо" if ok else "есть расхождения")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
