#!/usr/bin/env python3
"""Широкий поиск вывода ключей для токена `0x451`.

Оракул: у верного ключа расшифрованный поток клиента разбирается на
длинную цепочку GNET (в эталоне 275 пакетов), у неверного — единицы.
Поэтому «цепочка > 50» — надёжный признак верного ключа.

Перебираются:
  * ident — срезы тела токена и его варианты в виде строк;
  * resp  — срезы тела токена;
  * srand — все окна по 16 байт в серверном потоке после приветствия;
  * формулы: HMAC-MD5(ident, resp||srand), HMAC-MD5(ident, srand||resp),
    MD5(ident||resp||srand), MD5(resp||srand).
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

MAGIC = bytes.fromhex("092c7981")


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


def build(segs):
    data = sorted([s for s in segs if s[2]], key=lambda s: s[0])
    if not data:
        return b""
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


def score(buf):
    p = 0
    chain = 0
    covered = 0
    magic = 0
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            size, q2 = cuint(buf, q)
        except Exception:
            break
        e = q2 + size
        if e > len(buf) or t > 0x000FFFFF:
            break
        if buf[q2 : q2 + 4] == MAGIC:
            magic += 1
        chain += 1
        covered = e
        p = e
    return chain, covered, magic


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    items = []
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        cli = build(dirs[cp])
        sp = next(p for p in dirs if p != cp)
        srv = build(dirs[sp]) if sp in dirs else b""
        try:
            t, q = cuint(cli, 0)
            size, q2 = cuint(cli, q)
        except Exception:
            continue
        if t != 0x451:
            continue
        items.append((cp, sp, cli[q2 + size :], srv, cli[q2 : q2 + size]))
    items.sort(key=lambda it: -len(it[2]))
    cp, sp, tail, srv, body = items[0]
    print("соединение %s:%d <-> %s:%d, тело токена %d байт" % (cp[0], cp[1], sp[0], sp[1], len(body)))

    wid = body[0:4]
    idents = {}
    for a in range(0, len(body) + 1):
        for b in range(a + 1, min(a + 12, len(body)) + 1):
            idents["токен[%d:%d]" % (a, b)] = body[a:b]
    idents["WID-десят"] = str(int.from_bytes(wid, "big")).encode()
    idents["WID-шестнадц"] = wid.hex().encode()
    idents["WID-LE"] = wid[::-1]
    idents["пусто"] = b""

    resps = {}
    for a in range(0, len(body) + 1):
        for b in range(a + 8, len(body) + 1):
            resps["токен[%d:%d]" % (a, b)] = body[a:b]

    srands = {}
    for off in range(60, min(len(srv), 140)):
        srands["сервер[%d:%d]" % (off, off + 16)] = srv[off : off + 16]

    print("перебор: ident %d, resp %d, srand %d" % (len(idents), len(resps), len(srands)))
    best = []
    for iname, ident in idents.items():
        for rname, resp in resps.items():
            for sname, srand in srands.items():
                cands = (
                    ("hmac(ident,resp+srand)", hmac.new(ident, resp + srand, hashlib.md5).digest()),
                    ("hmac(ident,srand+resp)", hmac.new(ident, srand + resp, hashlib.md5).digest()),
                    ("md5(ident+resp+srand)", hashlib.md5(ident + resp + srand).digest()),
                    ("md5(resp+srand)", hashlib.md5(resp + srand).digest()),
                    ("md5(srand+resp)", hashlib.md5(srand + resp).digest()),
                )
                for fname, key in cands:
                    c, cov, m = score(rc4(key, tail))
                    if c > 20:
                        best.append((c, m, cov, iname, rname, sname, fname))
    best.sort(reverse=True)
    print("кандидатов с цепочкой > 20: %d" % len(best))
    for c, m, cov, iname, rname, sname, fname in best[:15]:
        print(
            "  цепочка %4d магия %3d покрытие %7d  ident=%s resp=%s srand=%s формула=%s"
            % (c, m, cov, iname, rname, sname, fname)
        )


if __name__ == "__main__":
    main()
