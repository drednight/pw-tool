#!/usr/bin/env python3
"""Атака известного текста на серверный поток текущей записи.

Структура (установлена):
  * classic-сервер (.102): открытый участок виден с `02 12 10 <16>` (20 байт),
    дальше начинается ЗАШИФРОВАННЫЙ поток сервера;
  * token-серверы: открыто только приветствие type1/size60 (62 байта),
    дальше тоже зашифрованный поток;
  * первые зашифрованные байты у всех совпадают: `2f 6b 13 7a ff` —
    значит серверный keystream общий для всех 17 соединений.

Проверяем: подходит ли эталонный серверный plaintext (s2c.bin) как
известный текст — тогда получим серверный keystream и сможем проверить
его на token-соединениях.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
REF = "/home/user/pw-tool/examples/session/s2c.bin"
MAGIC = bytes.fromhex("092c7981")
MAX_TYPE = 0x000FFFFF


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return ((b & 0x1F) << 16) | (buf[p + 1] << 8) | buf[p + 2], p + 3
    if b < 0xF0:
        return ((b & 0x0F) << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3], p + 4
    return (int.from_bytes(buf[p + 1:p + 5], "big"), p + 5)


def chain(buf, limit=None):
    """Разбор цепочки GNET; возвращает (пакетов, покрытие, магий)."""
    p = 0
    n = 0
    cov = 0
    mg = 0
    types = []
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        e = q2 + size
        if e > len(buf) or t > MAX_TYPE:
            break
        if buf[q2:q2 + 4] == MAGIC:
            mg += 1
        n += 1
        types.append((t, size))
        cov = e
        p = e
        if limit and n >= limit:
            break
    return n, cov, mg, types


def main():
    ref = open(REF, "rb").read()
    segs, _ = collect(P)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]

    classic_srv = None
    token_srv = []
    for (a, ap, b, bp), buf in bd.items():
        if ap == 29000 and bp != 29000:
            if buf[:3] == b"\x02\x12\x10":
                classic_srv = buf[20:]
            elif buf[:2] == b"\x01\x3c":
                token_srv.append((bp, buf[62:]))

    print("classic сервер: шифротекст %d байт, начало %s" % (len(classic_srv), classic_srv[:16].hex(" ")))
    print("token серверов: %d" % len(token_srv))

    # кандидат: эталонный plaintext как известный текст
    for n in (32, 64, 128, 256, 1024):
        if n > len(ref) or n > len(classic_srv):
            continue
        ks = bytes(a ^ b for a, b in zip(classic_srv[:n], ref[:n]))
        print("\n=== кандидат keystream из эталона, длина %d ===" % n)
        print("  ks[0:16] = %s" % ks[:16].hex(" "))
        for port, ct in token_srv[:3]:
            dec = bytes(a ^ b for a, b in zip(ct[:n], ks))
            ch = chain(dec)
            print("  token %d: цепочка %d, покрытие %d, магий %d, первые %s"
                  % (port, ch[0], ch[1], ch[2], dec[:24].hex(" ")))
        # и на самом classic
        dec = bytes(a ^ b for a, b in zip(classic_srv[:n], ks))
        ch = chain(dec)
        print("  classic: цепочка %d, покрытие %d, магий %d" % (ch[0], ch[1], ch[2]))

    # вариант: plaintext = первый пакет эталона (type4 len29) — тот же текст,
    # но длины пакета могли измениться
    print("\n=== как выглядит эталонный s2c (первые 64) ===")
    print("  %s" % ref[:64].hex(" "))
    ch = chain(ref)
    print("  цепочка эталона: %d пакетов, покрытие %d" % (ch[0], ch[1]))
    print("  первые пакеты: %s" % ch[3][:6])


if __name__ == "__main__":
    main()
