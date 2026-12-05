#!/usr/bin/env python3
"""Классифицировать поток записи: зашифрован он или нет.

Признаки, по которым поток считается открытым:
  * первый байт — не признак шифра;
  * цепочка GNET-пакетов идёт с начала и не рвётся;
  * в теле пакетов виден WID клиента и магия `09 2c 79 81`.

Скрипт разбирает поток как есть (без RC4) и, если цепочка идёт, печатает
её и найденные значения. Если цепочка рвётся сразу — поток зашифрован,
и нужен ключ.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_pkt import cuint  # noqa: E402

MAGIC = bytes.fromhex("092c7981")
MAX_TYPE = 0x000FFFFF


def parse_at(buf, p):
    try:
        t, q = cuint(buf, p)
        s, q2 = cuint(buf, q)
    except Exception:
        return None
    end = q2 + s
    if end > len(buf) or t > MAX_TYPE:
        return None
    return (t, q2, end)


def chain(buf, limit=40):
    """Цепочка GNET-пакетов с начала потока."""
    out = []
    p = 0
    while p < len(buf) and len(out) < limit:
        r = parse_at(buf, p)
        if r is None:
            break
        out.append((p, r[0], r[1], r[2]))
        p = r[2]
    return out


def find_magic(buf, limit=8):
    out = []
    i = 0
    while len(out) < limit:
        i = buf.find(MAGIC, i)
        if i < 0:
            break
        out.append(i)
        i += 1
    return out


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    print("=== соединения и разбор потока как есть ===")
    for key, ss in sorted(segs.items(), key=lambda kv: -sum(len(x[2]) for x in kv[1])):
        a, aport, b, bport = key
        if not (a.startswith("192.") or b.startswith("192.")):
            continue
        data = sorted([s for s in ss if s[2]], key=lambda s: s[0])
        if not data:
            continue
        base = data[0][0]
        buf = bytearray()
        for seq, flags, payload, ts in data:
            s = seq - base
            if s > len(buf):
                buf.extend(b"\x00" * (s - len(buf)))
            skip = max(0, len(buf) - s)
            if skip < len(payload):
                buf.extend(payload[skip:])
        buf = bytes(buf)
        ch = chain(buf)
        mag = find_magic(buf)
        cov = ch[-1][3] if ch else 0
        print(
            "%s:%d -> %s:%d  байт %d  пакетов %d  цепочка %d  покрытие %d/%d  магия@%s"
            % (
                a,
                aport,
                b,
                bport,
                len(buf),
                len(data),
                len(ch),
                cov,
                len(buf),
                mag[:4],
            )
        )
        if ch and len(ch) >= 3:
            for (p, t, body, end) in ch[:6]:
                print(
                    "    off=%-7d type=%-6d size=%-6d %s"
                    % (p, t, end - body, buf[body : body + 12].hex(" "))
                )


if __name__ == "__main__":
    main()
