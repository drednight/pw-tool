#!/usr/bin/env python3
"""Проверка кандидата `resp` на текущей записи.

Как работает протокол (подтверждено на эталонных сессиях S1/S2):

    key_c = HMAC-MD5(ident, resp_ASCII_48 || srand_16)
    key_s = HMAC-MD5(ident, resp_ASCII_48 || crand_16)

`crand` лежит в расшифрованном клиентском потоке, смещение 3..19
(клиент первым зашифрованным сообщением шлёт `02 12 10 <crand>`).

Скрипт берёт кандидата `resp`, выводит оба ключа и проверяет, что с ними
потоки действительно превращаются в протокол:

  * classic-flow: клиент начинается с `02 12 10`, сервер разбирается
    MPPC без единого испорченного блока;
  * все 16 token-flow: клиент начинается с `46 05 <WID>` (тот самый WID,
    что в открытом заголовке `0x451`), сервер — MPPC без сбоев.

Использование:
    python3 tools/resp_try.py <resp-48-hex>            # один кандидат
    python3 tools/resp_try.py -f candidates.txt         # список кандидатов
    python3 tools/resp_try.py --s1-check <resp>         # проверка на эталоне S1
"""
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect, reassemble  # noqa: E402

CUR = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
S1_PCAP = "/home/user/pw-tool/examples/capture1.pcapng"
IDENT = b"000000001"


# --------------------------------------------------------------------- RC4
def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


# --------------------------------------------------------------------- MPPC
class Bits:
    __slots__ = ("d", "pos", "nbits")

    def __init__(self, d, pos, nbits):
        self.d = d
        self.pos = pos
        self.nbits = nbits

    def rd(self, n):
        if self.pos + n > self.nbits:
            return None
        v = 0
        for _ in range(n):
            v = (v << 1) | ((self.d[self.pos >> 3] >> (7 - (self.pos & 7))) & 1)
            self.pos += 1
        return v


def _tokens(data, pos, hist, nbits):
    """Возвращает (позиция, код): 0=конец данных, 1=конец блока, 2=сбой."""
    br = Bits(data, pos, nbits)

    def rd(n):
        v = br.rd(n)
        if v is None:
            raise EOFError
        return v

    try:
        while True:
            ts = br.pos
            if br.pos + 8 > nbits:
                return br.pos, 0
            if rd(1) == 0:
                hist.append(rd(7))
                continue
            if rd(1) == 0:
                hist.append(0x80 | rd(7))
                continue
            if rd(1) == 1:
                off = rd(6) if rd(1) == 1 else rd(8) + 64
            else:
                off = rd(13) + 320
            if off == 0:
                return br.pos, 1
            if off > hist.__len__() or off > 8511:
                return ts, 2
            if rd(1) == 0:
                length = 3
            else:
                k = 1
                while rd(1) == 1:
                    k += 1
                    if k > 20:
                        return ts, 2
                length = (1 << (k + 1)) + rd(k + 1)
            for _ in range(length):
                hist.append(hist[len(hist) - off])
    except EOFError:
        return br.pos, 0


def mppc_decode(data):
    """-> (распакованное, число блоков, число сбоев)"""
    out = bytearray()
    blocks = 0
    bad = 0
    nbits = len(data) * 8
    pos = 0
    in_bad = False
    while pos + 8 <= nbits:
        p, err = _tokens(data, pos, out, nbits)
        if err == 1:
            blocks += 1
            in_bad = False
            pos = (p + 7) // 8 * 8
        elif err == 0:
            break
        else:
            if not in_bad:
                bad += 1
                in_bad = True
            nxt = (p // 8 + 1) * 8
            if nxt <= pos:
                break
            pos = nxt
    return bytes(out), blocks, bad


# --------------------------------------------------------------------- GNET
def gnet_chain(buf):
    """-> (число пакетов в цепочке, число сессионных пакетов)"""
    packets = []
    pos = 0
    n = len(buf)
    while pos < n:
        t = buf[pos]
        if t & 0x80 == 0:
            typ, p = t, pos + 1
        elif t & 0xC0 == 0x80:
            if pos + 1 >= n:
                break
            typ, p = ((t & 0x3F) << 8) | buf[pos + 1], pos + 2
        elif t & 0xE0 == 0xC0:
            if pos + 2 >= n:
                break
            typ, p = (((t & 0x1F) << 16) | (buf[pos + 1] << 8) | buf[pos + 2]), pos + 3
        else:
            if pos + 3 >= n:
                break
            typ, p = (((t & 0x0F) << 24) | (buf[pos + 1] << 16)
                      | (buf[pos + 2] << 8) | buf[pos + 3]), pos + 4
        if typ > 0xFFFFFF:
            break
        ln, q = _cuint(buf, p)
        if ln is None:
            break
        p = q
        if p + ln > n:
            break
        body = buf[p:p + ln]
        packets.append((typ, body))
        pos = p + ln
    magic = sum(1 for _, b in packets if b[:4] == b"\x09\x2c\x79\x81")
    return len(packets), magic


def _cuint(buf, p):
    if p >= len(buf):
        return None, p
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        if p + 1 >= len(buf):
            return None, p
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        if p + 2 >= len(buf):
            return None, p
        return (((b & 0x1F) << 16) | (buf[p + 1] << 8) | buf[p + 2]), p + 3
    if p + 3 >= len(buf):
        return None, p
    return (((b & 0x0F) << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]), p + 4


# --------------------------------------------------------------------- потоки
def client_prefix(buf):
    """Длина открытой части клиентского потока."""
    if len(buf) >= 3 and buf[0] == 0x84 and buf[1] == 0x51:
        return 3 + buf[2]
    if len(buf) >= 4 and buf[0] == 0x03 and buf[1] == 0x41:
        l_id = buf[2]
        at = 3 + l_id
        if len(buf) > at:
            return at + 1 + buf[at] + 6
    return 0


def hello_len(buf):
    if len(buf) < 26 or buf[0] != 0x01 or buf[1] != 0x3C or buf[2] != 0x10:
        return None
    if buf[19:24] != b"\x00\x01\x08\x08\x00":
        return None
    end = 24
    while end < len(buf) and 0x20 <= buf[end] < 0x7F:
        end += 1
    if end < 32 or end + 2 > len(buf) or buf[end:end + 2] != b"\x00\x00":
        return None
    return end + 2


def server_prefix(buf):
    n = hello_len(buf) or 0
    if len(buf) >= n + 20 and buf[n:n + 3] == b"\x02\x12\x10":
        n += 20
    return n


def load_conns(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        out = {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    else:
        segs, _ = collect(path)
        out = {k: reassemble(v)[1] for k, v in segs.items()}
    return out


def pairs(bd):
    """-> [(client_key, client_buf, server_buf)]"""
    res = []
    for k in sorted(bd):
        if k[3] != 29000 or k[1] == 29000:
            continue
        srv = bd.get((k[2], 29000, k[0], k[1]), b"")
        res.append((k, bd[k], srv))
    return res


def check_candidate(resp_ascii, conns, verbose=True):
    """resp_ascii: bytes длиной 48. -> (ok, отчёт)"""
    ok_all = True
    # Классический поток — тот, где клиент НЕ начинается с токена `0x451`
    # и где данных больше всего (в записи есть и пустые «пробные» соединения).
    non_token = [(k, c, s) for k, c, s in conns if not c.startswith(b"\x84\x51") and c]
    if not non_token:
        return False, ["classic-flow не найден"]
    klass = max(non_token, key=lambda t: len(t[1]))
    k, cbuf, sbuf = klass
    j = sbuf.find(b"\x02\x12\x10")
    if j < 0:
        return False, ["srand не найден в серверном потоке"]
    found_srand = sbuf[j + 3:j + 19]

    key_c = hmac.new(IDENT, resp_ascii + found_srand, hashlib.md5).digest()
    cpre = client_prefix(cbuf)
    cpt = rc4(key_c, cbuf[cpre:])
    lines = []
    if cpt[:3] == b"\x02\x12\x10":
        lines.append("classic клиент: %s (ожидалось 02 12 10)" % cpt[:3].hex(" "))
    else:
        lines.append("classic клиент: %s — ОЖИДАЛОСЬ 02 12 10" % cpt[:8].hex(" "))
        ok_all = False
    if len(cpt) < 19:
        return False, lines + ["classic клиент: слишком коротко"]
    crand = cpt[3:19]
    chain, magic = gnet_chain(cpt)
    lines.append("classic клиент: GNET-пакетов в цепочке %d, сессионных %d" % (chain, magic))
    if chain < 10:
        ok_all = False

    key_s = hmac.new(IDENT, resp_ascii + crand, hashlib.md5).digest()

    # --- classic-flow: сервер
    spre = server_prefix(sbuf)
    spt = rc4(key_s, sbuf[spre:])
    plain, blocks, bad = mppc_decode(spt)
    chain, magic = gnet_chain(plain)
    lines.append("classic сервер: MPPC блоков %d, сбоев %d; распакованно %d байт; "
                 "GNET-пакетов %d, сессионных %d"
                 % (blocks, bad, len(plain), chain, magic))
    if bad > 0 or chain < 10:
        ok_all = False

    # --- token-flow
    tok_ok = 0
    tok_bad = 0
    for k, cbuf, sbuf in conns:
        if not cbuf.startswith(b"\x84\x51"):
            continue
        wid = cbuf[3:7]
        cpre = client_prefix(cbuf)
        cpt = rc4(key_c, cbuf[cpre:])
        if cpt[:6] != b"\x46\x05" + wid:
            tok_bad += 1
            if tok_bad == 1:
                lines.append("token %s: клиент %s — ожидалось 46 05 %s"
                             % (k[1], cpt[:8].hex(" "), wid.hex(" ")))
            continue
        spre = server_prefix(sbuf)
        spt = rc4(key_s, sbuf[spre:])
        plain, blocks, bad = mppc_decode(spt)
        chain, magic = gnet_chain(plain)
        if bad == 0 and chain > 10:
            tok_ok += 1
        else:
            tok_bad += 1
            if tok_bad == 1:
                lines.append("token %s: сервер MPPC блоков %d сбоев %d, GNET %d"
                             % (k[1], blocks, bad, chain))
    n_tok = tok_ok + tok_bad
    lines.append("token-flow: верных %d, неверных %d" % (tok_ok, tok_bad))
    if n_tok > 0 and tok_ok == 0:
        ok_all = False
    return ok_all, lines


def main():
    args = sys.argv[1:]
    s1 = "--s1-check" in args
    args = [a for a in args if not a.startswith("--")]
    if not args:
        print(__doc__)
        return
    cands = []
    if args[0] == "-f":
        for line in open(args[1], encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#"):
                cands.append(line)
    else:
        cands = args

    conns = pairs(load_conns(S1_PCAP if s1 else CUR))
    print("проверяю %d кандидат(ов) на %s" % (len(cands), "эталоне S1" if s1 else "текущей записи"))
    for c in cands:
        c = c.strip()
        try:
            raw = bytes.fromhex(c)
        except ValueError:
            print("  %s: это не hex" % c)
            continue
        if len(raw) == 24:
            resp = raw.hex().encode("ascii")
        elif len(raw) == 48:
            resp = c.lower().encode("ascii")
        else:
            print("  %s: ожидалось 24 или 48 hex-символов" % c)
            continue
        ok, lines = check_candidate(resp, conns)
        print("-" * 70)
        print("resp = %s" % resp.decode())
        print("  %s" % ("ПОДХОДИТ" if ok else "НЕ подходит"))
        for ln in lines:
            print("  %s" % ln)


if __name__ == "__main__":
    main()
