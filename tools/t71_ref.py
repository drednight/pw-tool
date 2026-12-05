#!/usr/bin/env python3
"""Эталонная сессия: где в расшифрованном потоке сервера лежит type 71.

Сравниваем с текущей записью, где type 71 виден прямо в открытом виде
(и в классическом соединении .102, и в 16 токенных).
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")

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


def chain(buf):
    out = []
    p = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        e = q2 + size
        if e > len(buf) or t > MAX_TYPE:
            break
        out.append((p, t, q2, e))
        p = e
    return out


def main():
    s2c = open("/home/user/pw-tool/examples/session/s2c.bin", "rb").read()
    c2s = open("/home/user/pw-tool/examples/session/c2s.bin", "rb").read()
    pk = chain(s2c)
    print("s2c: %d пакетов в цепочке, конец %d из %d" % (len(pk), pk[-1][3], len(s2c)))
    for (p, t, b, e) in pk:
        if t in (71, 0x47):
            print("\n=== type %d в s2c: off=%d body=%d..%d len=%d" % (t, p, b, e, e - b))
            print("  body = %s" % s2c[b:e].hex(" "))
            print("  до   = %s" % s2c[max(0, p - 16):p].hex(" "))
            print("  после= %s" % s2c[e:e + 32].hex(" "))
    print("\n=== первые пакеты s2c ===")
    for (p, t, b, e) in pk[:12]:
        print("  off=%-6d type=%-6d len=%-5d body=%s" % (p, t, e - b, s2c[b:e][:24].hex(" ")))
    print("\n=== первые пакеты c2s (chain %d) ===" % len(chain(c2s)))
    for (p, t, b, e) in chain(c2s)[:12]:
        print("  off=%-6d type=%-6d len=%-5d body=%s" % (p, t, e - b, c2s[b:e][:24].hex(" ")))


if __name__ == "__main__":
    main()
