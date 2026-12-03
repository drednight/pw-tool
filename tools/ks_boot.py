#!/usr/bin/env python3
"""Восстановление общего клиентского keystream по опорным точкам.

Идея: клиентский keystream общий для классического соединения и всех
токенных (это подтверждено XOR-проверкой). Опopные точки plaintext:

  * начало токенного потока: GNET-пакет `46 05 <WID 4>`;
  * сессионная магия `09 2c 79 81` в пакетах `52 0c` (как в эталоне);
  * нули в теле тех же пакетов.

Из известного plaintext получаем keystream в этих позициях; затем
проверяем, что расшифрованный поток даёт непрерывную цепочку GNET.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

MAGIC = bytes.fromhex("092c7981")


def gnet_chain(buf):
    """Строгая цепочка GNET: [(off, kind, body_start, end)]."""
    out = []
    p = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        e = q2 + size
        if e > len(buf) or t > 0x000FFFFF:
            break
        out.append((p, t, q2, e))
        p = e
    return out


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        if p + 1 >= len(buf):
            raise ValueError
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        if p + 2 >= len(buf):
            raise ValueError
        return ((b & 0x1F) << 16) | (buf[p + 1] << 8) | buf[p + 2], p + 3
    if b < 0xF0:
        if p + 3 >= len(buf):
            raise ValueError
        return ((b & 0x0F) << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3], p + 4
    raise ValueError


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
        conns.append(((a, ap, b, bp), cli, bd.get((b, bp, a, ap), b"")))
    conns.sort(key=lambda x: x[0][1])

    tok = [(k, cli, srv) for k, cli, srv in conns if len(cli) >= 49 and cli[0] == 0x84]
    classic = [(k, cli, srv) for k, cli, srv in conns if not (len(cli) >= 49 and cli[0] == 0x84)]
    print("токенных %d, классических %d" % (len(tok), len(classic)))

    # --- опорные точки: WID в начале потока ---
    ks = {}
    conflict = 0
    for k, cli, srv in tok:
        wid = cli[3:7]
        ct = cli[49:]
        for i in range(6):
            v = ct[i] ^ (bytes([0x46, 0x05]) + wid)[i]
            if i in ks and ks[i] != v:
                conflict += 1
            ks[i] = v
    print("WID-опоры: конфликтов %d, ks[0:6] = %s" % (conflict, bytes(ks[i] for i in range(6)).hex(" ")))

    # --- классическое соединение под тем же keystream ---
    kc, ccli, csrv = classic[0]
    head = bytes(ccli[i] ^ ks[i] for i in range(6))
    print("классический pt[0:6] = %s  (ожидание 02 12 10 ...)" % head.hex(" "))

    # --- ищем позиции магии: pt[p:p+4] == MAGIC ---
    print("\n=== кандидаты на магию в токенном потоке ===")
    for k, cli, srv in tok[:6]:
        ct = cli[49:]
        n = min(len(ct), 400)
        cands = []
        for p in range(0, n - 4):
            # ks известна только в первых 6 байтах; дальше подбираем
            # предполагая, что поток состоит из пакетов длиной 14
            pass
        # используем ks из первых 6 байт: если пакет начинается с 46 05,
        # то известен только первый байт его тела
        cands = []
        for p in range(n - 4):
            # при pt[p]=0x46? нет. Пробуем: магия на позиции p ->
            # тогда ct[p]^ks[p] должно быть 09, но ks[p] неизвестна.
            pass
        # Вместо этого: проверяем гипотезу «пакет длиной 14, магия в начале тела»
        for period in (14, 15, 16, 18, 20):
            for start in range(0, 40):
                ok = True
                derived = dict(ks)
                p = start
                while p + 4 <= n:
                    for i in range(4):
                        v = ct[p + i] ^ MAGIC[i]
                        if p + i in derived and derived[p + i] != v:
                            ok = False
                            break
                        derived[p + i] = v
                    if not ok:
                        break
                    p += period
                if ok and len(derived) > 8:
                    print("  %s:%d период=%d старт=%d -> ks[0:6]=%s" % (
                        k[0], k[1], period, start, bytes(derived[i] for i in range(6)).hex(" ")))
                    break

    # --- пробуем decrypt классического потока с ks из WID-опор ---
    print("\n=== цепочка GNET классического потока под гипотезой ks ===")
    n = min(len(ccli), 200)
    pt = bytes(ccli[i] ^ ks.get(i, 0) for i in range(n))
    print("  pt[0:40] = %s" % pt[:40].hex(" "))


if __name__ == "__main__":
    main()
