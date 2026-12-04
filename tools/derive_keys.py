#!/usr/bin/env python3
"""Проверить вывод ключей и попробовать тот же вывод для токена `0x451`.

Эталон: клиент шлёт `03 41 <len> ident <len> resp`, сервер — `02 12 10 <srand>`.
Ключи: key_c = HMAC-MD5(ident, resp||srand), key_s = HMAC-MD5(ident, resp||crand).

Сначала проверяем формулу на эталоне (ключи известны), потом перебираем
разумные варианты для нового формата `0x451` и оцениваем результат по
длине цепочки GNET и числу пакетов с магией сессии.
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

MAGIC = bytes.fromhex("092c7981")
KEY_C_REF = bytes.fromhex("b23cf8bfb3929930a81b4d87ed36418c")
KEY_S_REF = bytes.fromhex("d89b0349436a60096639f9f8d38242c8")
REF_CAP = "examples/session/capture_1795785005.pcap"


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


def hmac_md5(key, msg):
    return hmac.new(key, msg, hashlib.md5).digest()


def verify_reference():
    """Формула должна дать известные ключи эталона."""
    segs, _ = collect(REF_CAP)
    cli = srv = None
    for (a, ap, b, bp), ss in segs.items():
        if ap != 29000 and bp == 29000 and len(ss) > 10:
            cli = build(ss)
        if ap == 29000 and len(ss) > 10:
            srv = build(ss)
    if cli is None or srv is None:
        print("эталон не разобран")
        return
    # клиент: 03 41 <len:1> ident <len:1> resp
    # Разбор как в rust/src/gnet.rs: ident = first[3..12], l1 = first[12].
    assert cli[0] == 0x03, cli[:4].hex()
    ident = cli[3:12]
    l_resp = cli[12]
    resp = cli[13 : 13 + l_resp]
    # сервер: 01 3c ... (62 байта) затем 02 12 10 <srand16>
    srand = srv[65:81]
    print("эталон: ident=%r len=%d resp=%d байт srand=%s" % (ident, len(ident), len(resp), srand.hex()))
    key_c = hmac_md5(ident, resp + srand)
    print("  key_c = %s  %s" % (key_c.hex(), "СОВПАЛ" if key_c == KEY_C_REF else "НЕ СОВПАЛ"))
    # клиентский зашифрованный поток начинается после первого пакета
    c2s = rc4(key_c, cli[2 + 65 :])
    crand = c2s[3:19]
    key_s = hmac_md5(ident, resp + crand)
    print("  key_s = %s  %s" % (key_s.hex(), "СОВПАЛ" if key_s == KEY_S_REF else "НЕ СОВПАЛ"))
    print("  цепочка клиента: %s" % (score(c2s),))


def candidates(body, srv):
    """Разные варианты ident/resp/srand для токена `0x451`."""
    wid = body[0:4]
    magic = body[4:8]
    tail = body[14:46]
    idents = {
        "wid-байты": wid,
        "wid-десят": str(int.from_bytes(wid, "big")).encode(),
        "wid-шестнадц": wid.hex().encode(),
        "magic": magic,
        "magic+wid": magic + wid,
        "wid+magic": wid + magic,
        "пусто": b"",
    }
    resps = {
        "хвост32": tail,
        "хвост32-шестнадц": tail.hex().encode(),
        "с14-46": body[14:46],
        "с8-46": body[8:46],
        "с12-46": body[12:46],
        "тело-целиком": body,
    }
    srands = {
        "сервер62+3": srv[65:81],
        "сервер62+8": srv[70:86],
        "сервер62+9": srv[71:87],
        "сервер62+2": srv[64:80],
        "сервер62+5": srv[67:83],
        "сервер62+14": srv[76:92],
    }
    return idents, resps, srands


def main():
    verify_reference()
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
    if not items:
        print("токенов 0x451 не найдено")
        return
    cp, sp, tail, srv, body = items[0]
    print("\nсоединение %s:%d <-> %s:%d" % (cp[0], cp[1], sp[0], sp[1]))
    print("тело токена: %s" % body.hex(" "))
    print("сервер: %s" % srv[:100].hex(" "))
    idents, resps, srands = candidates(body, srv)
    best = []
    for iname, ident in idents.items():
        for rname, resp in resps.items():
            for sname, srand in srands.items():
                for order in ("resp+srand", "srand+resp"):
                    msg = resp + srand if order == "resp+srand" else srand + resp
                    key = hmac_md5(ident, msg)
                    plain = rc4(key, tail)
                    c, cov, m = score(plain)
                    best.append((c, m, cov, iname, rname, sname, order))
    best.sort(reverse=True)
    print("\nлучшие варианты вывода ключа:")
    for c, m, cov, iname, rname, sname, order in best[:10]:
        print(
            "  цепочка %4d магия %3d покрытие %7d  ident=%s resp=%s srand=%s порядок=%s"
            % (c, m, cov, iname, rname, sname, order)
        )


if __name__ == "__main__":
    main()
