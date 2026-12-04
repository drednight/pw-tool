#!/usr/bin/env python3
"""Синтезировать запись: заменить ident и resp, перешифровать под новые ключи.

Зачем это нужно
---------------
В записанном трафике рукопожатие лежит открытым:

    03 41 <len> <ident> <len> <resp> ...

* `ident` — идентификатор учётной записи (PID);
* `resp` — HMAC-MD5 от хэша пароля под challenge сервера, то есть производная
  от пароля. Сама по себе она даёт офлайн-оракул для перебора пароля: зная
  challenge из той же записи, можно проверить любую догадку.

Ключи сессии выводятся из этих двух величин и случайных значений:

    key_c = HMAC-MD5(ident, resp || srand)
    key_s = HMAC-MD5(ident, resp || crand)

Поэтому замена `ident` и `resp` тянет за собой смену ключей — и весь
зашифрованный трафик придётся перешифровать.

Как это делается
----------------
RC4 — потоковый шифр: `шифротекст = открытый текст XOR ключевой поток`.
Значит, если открытый текст оставить байт в байт, а ключ заменить, то

    новый шифротекст = старый шифротекст XOR (старый поток XOR новый поток)

Длина не меняется, границы блоков MPPC не съезжают, расшифрованный поток
получается **ровно тем же**. Проверяется это сравнением с исходником.

Замена делается на месте, в байтах файла: правится только полезная
нагрузка TCP-сегментов, все заголовки, временные метки и длина файла
остаются прежними.

Что НЕ меняется
----------------
* расшифрованные потоки (`s2c.bin`, `c2s.bin`) — байт в байт;
* `srand`, `crand` и challenge сервера — это случайные значения, не секреты;
* содержимое игрового трафика (ники, гильдии, чат) — это и есть доказательная
  база, ради которой запись опубликована.

Использование
-------------
    python3 tools/sanitize_capture.py --in FILE --out FILE [--report]

    # в файл на месте:
    python3 tools/sanitize_capture.py --in FILE [--report]

Ключи и ident нового рукопожатия задаются константами ниже: они
одинаковы для всех файлов, чтобы в репозитории был ровно один
заглушечный «учётный записей».
"""
import argparse
import hashlib
import hmac
import os
import struct
import sys

# Заглушки вместо настоящих данных учётной записи.
# Длина ident' совпадает с длиной настоящего (9 байт) — иначе сдвинулись бы
# все смещения в рукопожатии и пришлось бы пересобирать TCP-сегменты.
SYNTH_IDENT = b"000000001"
# resp — 48 ASCII-символов (24 байта в шестнадцатеричной записи).
SYNTH_RESP = b"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978"

LINK_ETHERNET = 1
LINK_RAW = 101
LINK_LINUX_SLL = 113

# Порт игрового сервера — как `GNET_PORT` в `rust/src/net.rs`.
GNET_PORT = 29000


# ---------------------------------------------------------------- крипто

def rc4_keystream(key, n):
    """Ключевой поток RC4 (n байт) — без шифрования данных."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def hmac_md5(key, msg):
    return hmac.new(key, msg, hashlib.md5).digest()


# ---------------------------------------------------------------- pcap

class Pkt:
    """Один сегмент TCP: где в файле лежит его полезная нагрузка."""

    __slots__ = ("idx", "file_off", "payload", "seq", "src", "sport",
                 "dst", "dport")

    def __init__(self, idx, file_off, payload, seq, src, sport, dst, dport):
        self.idx = idx
        self.file_off = file_off
        self.payload = payload
        self.seq = seq
        self.src = src
        self.sport = sport
        self.dst = dst
        self.dport = dport

    @property
    def direction(self):
        return (self.src, self.sport, self.dst, self.dport)


def _parse_ip(ip):
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return None
    ihl = (ip[0] & 0xF) * 4
    if len(ip) < ihl:
        return None
    total = struct.unpack(">H", ip[2:4])[0]
    proto = ip[9]
    src = (ip[12], ip[13], ip[14], ip[15])
    dst = (ip[16], ip[17], ip[18], ip[19])
    end = total if 0 < total <= len(ip) else len(ip)
    return src, dst, proto, ip[ihl:end]


def _parse_tcp(body):
    if len(body) < 20:
        return None
    sport, dport = struct.unpack(">HH", body[:4])
    seq = struct.unpack(">I", body[4:8])[0]
    thl = (body[12] >> 4) * 4
    if thl < 20 or len(body) < thl:
        return None
    return sport, dport, seq, body[thl:]


def _tcp_payload_range(linktype, pkt):
    """Смещение и длина полезной нагрузки TCP внутри кадра (или None)."""
    if linktype == LINK_ETHERNET:
        if len(pkt) < 14:
            return None
        etype = struct.unpack(">H", pkt[12:14])[0]
        off = 14
        if etype == 0x8100 and len(pkt) >= 18:
            etype = struct.unpack(">H", pkt[16:18])[0]
            off = 18
        if etype != 0x0800:
            return None
        ip = pkt[off:]
    elif linktype == LINK_RAW:
        off = 0
        ip = pkt
    elif linktype == LINK_LINUX_SLL:
        if len(pkt) < 16 or struct.unpack(">H", pkt[14:16])[0] != 0x0800:
            return None
        off = 16
        ip = pkt[16:]
    else:
        return None
    parsed = _parse_ip(ip)
    if parsed is None or parsed[2] != 6:
        return None
    src, dst, _proto, body = parsed
    tcp = _parse_tcp(body)
    if tcp is None or not tcp[3]:
        return None
    sport, dport, seq, payload = tcp
    ihl = (ip[0] & 0xF) * 4
    thl = (body[12] >> 4) * 4
    return off + ihl + thl, len(payload), seq, src, sport, dst, dport


def read_pcap_classic(buf):
    """Классический pcap: (linktype, [(смещение данных, кадр)])."""
    magic = bytes(buf[:4])
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise SystemExit("неизвестный формат pcap")
    linktype = struct.unpack(endian + "I", bytes(buf[20:24]))[0]
    out = []
    off = 24
    n = len(buf)
    while off + 16 <= n:
        _ts, _us, incl, _orig = struct.unpack(endian + "IIII",
                                              bytes(buf[off:off + 16]))
        off += 16
        if off + incl > n:
            break
        out.append((off, bytes(buf[off:off + incl])))
        off += incl
    return linktype, out


def read_pcapng(buf):
    """pcapng: (linktype, [(смещение данных, кадр)])."""
    out = []
    linktypes = []
    off = 0
    endian = "<"
    n = len(buf)
    while off + 12 <= n:
        btype, blen = struct.unpack(endian + "II", bytes(buf[off:off + 8]))
        if blen < 12 or off + blen > n:
            break
        body = bytes(buf[off + 8:off + blen - 4])
        if btype == 0x0A0D0D0A:
            magic = struct.unpack(endian + "I", body[:4])[0]
            endian = "<" if magic == 0x1A2B3C4D else ">"
        elif btype == 0x00000001:
            linktypes.append(struct.unpack(endian + "H", body[:2])[0])
        elif btype == 0x00000006:
            cap = struct.unpack(endian + "I", body[12:16])[0]
            out.append((off + 28, bytes(buf[off + 28:off + 28 + cap])))
        elif btype == 0x00000003:
            out.append((off + 8, body))
        off += blen
    linktype = linktypes[0] if linktypes else LINK_ETHERNET
    return linktype, out


def read_capture(path):
    """Прочитать запись: (linktype, список пакетов)."""
    with open(path, "rb") as f:
        raw = f.read()
    buf = bytearray(raw)
    if bytes(buf[:4]) == b"\x0a\x0d\x0d\x0a":
        linktype, frames = read_pcapng(buf)
    else:
        linktype, frames = read_pcap_classic(buf)
    pkts = []
    for idx, (off, frame) in enumerate(frames):
        rng = _tcp_payload_range(linktype, frame)
        if rng is None:
            continue
        payload_off, payload_len, seq, src, sport, dst, dport = rng
        # Программа смотрит только на соединения игрового сервера (порт 29000).
        if dport != GNET_PORT and sport != GNET_PORT:
            continue
        pkts.append(Pkt(idx, off + payload_off,
                        bytes(buf[off + payload_off:
                                   off + payload_off + payload_len]),
                        seq, src, sport, dst, dport))
    return linktype, frames, pkts


# ---------------------------------------------------------------- потоки

def build_stream(pkts):
    """Склейка TCP-потока направления — ровно как в `rust/src/gnet.rs`.

    Возвращает (поток, [(смещение в файле, сдвиг в полезной нагрузке,
    смещение в потоке, длина)]).

    Клиент и сервер собираются по-разному (так же, как в программе):
    клиентские посылки идут списком в порядке `seq`, повторы отбрасываются;
    серверные лежат в `BTreeMap` по `seq`, поэтому при одинаковом `seq`
    побеждает последний.
    """
    return _build(pkts, server=False)


def build_server_stream(pkts):
    """Серверный поток — как `Session::server_chunks` в `rust/src/gnet.rs`."""
    return _build(pkts, server=True)


def _build(pkts, server):
    data = [p for p in pkts if p.payload]
    if not data:
        return b"", []
    buf = bytearray()
    mapping = []
    if server:
        # BTreeMap<seq, ...>: при одинаковом seq остаётся последний.
        by_seq = {}
        for p in data:
            by_seq[p.seq] = p
        order = [by_seq[seq] for seq in sorted(by_seq)]
        pos = order[0].seq
    else:
        # Стабильная сортировка по seq: при одинаковом seq порядок появления.
        order = sorted(data, key=lambda p: (p.seq, p.idx))
        pos = None
    for p in order:
        seq = p.seq
        d = p.payload
        if pos is None:
            mapping.append((p.file_off, 0, len(buf), len(d)))
            buf.extend(d)
            pos = seq + len(d)
            continue
        if seq + len(d) <= pos:
            continue  # сегмент целиком уже есть — это повтор
        if seq > pos:
            buf.extend(b"\x00" * (seq - pos))  # пропуск: сдвиг ключа не сбить
        skip = max(0, pos - seq)
        if skip < len(d):
            mapping.append((p.file_off, skip, len(buf), len(d) - skip))
            buf.extend(d[skip:])
        pos = seq + len(d)
    return bytes(buf), mapping


def hello_len(buf):
    """Длина приветствия сервера `01 <len> ...`."""
    if len(buf) < 2 or buf[0] != 0x01:
        return None
    return 2 + buf[1]


def client_plain_prefix(buf):
    """Длина открытой части клиентского потока (как в rust/src/gnet.rs)."""
    if len(buf) < 3:
        return 0
    if buf[0] == 0x84 and buf[1] == 0x51:
        return 3 + buf[2]
    if buf[0] == 0x03 and buf[1] == 0x41:
        l_id = buf[2]
        at = 3 + l_id
        if len(buf) <= at:
            return 0
        end = at + 1 + buf[at]
        if len(buf) >= end + 6 and buf[end] == 0x02 and buf[end + 1] == 0x04 \
                and buf[end + 2:end + 6] == b"\xff\xff\xff\xff":
            return end + 6
        return end
    return 0


def server_plain_prefix(buf):
    """Длина открытой части серверного потока (как в rust/src/gnet.rs)."""
    n = hello_len(buf) or 0
    if len(buf) >= n + 20 and buf[n:n + 3] == b"\x02\x12\x10":
        n += 20
    return n


# ---------------------------------------------------------------- замена

def parse_handshake(cli):
    """(ident, resp, длина открытой части) из клиентского потока."""
    if len(cli) < 13 or cli[0] != 0x03 or cli[1] != 0x41:
        return None
    l_id = cli[2]
    if l_id == 0 or 3 + l_id >= len(cli):
        return None
    l_resp = cli[3 + l_id]
    if l_resp == 0 or 4 + l_id + l_resp > len(cli):
        return None
    ident = cli[3:3 + l_id]
    resp = cli[4 + l_id:4 + l_id + l_resp]
    return ident, resp, client_plain_prefix(cli)


def plan(cli, srv):
    """Что заменить в одном соединении.

    Возвращает (правки открытой части клиента, XOR-поправка клиента,
    XOR-поправка сервера, новые ключи) либо None.
    """
    hs = parse_handshake(cli)
    if hs is None:
        return None
    ident, resp, pc = hs
    if len(ident) != len(SYNTH_IDENT) or len(resp) != len(SYNTH_RESP):
        raise SystemExit(
            "длина ident (%d) или resp (%d) не совпадает с заглушкой" %
            (len(ident), len(resp)))

    hl = hello_len(srv)
    if hl is None:
        return None
    soff = srv.find(b"\x02\x12\x10", hl)
    if soff < 0 or soff + 19 > len(srv):
        return None
    srand = srv[soff + 3:soff + 19]
    ps = server_plain_prefix(srv)

    # Старые ключи — из настоящего рукопожатия.
    key_c_old = hmac_md5(ident, resp + srand)
    ks_old_c = rc4_keystream(key_c_old, len(cli) - pc)
    plain_c = xor(cli[pc:], ks_old_c)
    crand = plain_c[3:19]
    key_s_old = hmac_md5(ident, resp + crand)

    # Новые ключи — из заглушек. srand и crand остаются: это случайные
    # значения, а не секреты, и от них ключи зависят.
    key_c_new = hmac_md5(SYNTH_IDENT, SYNTH_RESP + srand)
    key_s_new = hmac_md5(SYNTH_IDENT, SYNTH_RESP + crand)
    ks_new_c = rc4_keystream(key_c_new, len(cli) - pc)
    ks_new_s = rc4_keystream(key_s_new, len(srv) - ps)

    l_id = cli[2]
    plain_edits = [
        (3, SYNTH_IDENT),
        (4 + l_id, SYNTH_RESP),
    ]
    delta_c = xor(ks_old_c, ks_new_c)
    delta_s = xor(rc4_keystream(key_s_old, len(srv) - ps), ks_new_s)
    return plain_edits, delta_c, delta_s, pc, ps, key_c_new, key_s_new


def _apply(buf, mapping, stream):
    """Записать поток обратно в байты файла."""
    for file_off, skip, stream_off, length in mapping:
        at = file_off + skip
        buf[at:at + length] = stream[stream_off:stream_off + length]


def _addr(a):
    return "%d.%d.%d.%d" % a


def sanitize_file(path, out_path=None):
    """Синтезировать запись. Возвращает список строк отчёта."""
    linktype, _frames, pkts = read_capture(path)
    with open(path, "rb") as f:
        buf = bytearray(f.read())

    # Соединения: пара (адрес, порт) в обе стороны.
    conns = {}
    for p in pkts:
        key = frozenset(((p.src, p.sport), (p.dst, p.dport)))
        conns.setdefault(key, []).append(p)

    lines = []
    for key in sorted(conns, key=lambda k: sorted(k)):
        by_dir = {}
        for p in conns[key]:
            by_dir.setdefault(p.direction, []).append(p)
        # Направление «к серверу» — как в программе: dport == 29000.
        cli_dir = srv_dir = None
        streams = {}
        for direction, pl in by_dir.items():
            if direction[3] == GNET_PORT:
                cli_dir = direction
                streams[direction] = build_stream(pl)
            else:
                srv_dir = direction
                streams[direction] = build_server_stream(pl)
        if cli_dir is None or srv_dir is None:
            continue
        cli, cli_map = streams[cli_dir]
        srv, srv_map = streams[srv_dir]
        res = plan(cli, srv)
        if res is None:
            continue
        plain_edits, delta_c, delta_s, pc, ps, key_c_new, key_s_new = res

        # Открытая часть клиента: ident и resp.
        cli = bytearray(cli)
        for off, data in plain_edits:
            cli[off:off + len(data)] = data

        # Зашифрованные части: XOR-поправка.
        for i, d in enumerate(delta_c):
            cli[pc + i] ^= d
        srv = bytearray(srv)
        for i, d in enumerate(delta_s):
            srv[ps + i] ^= d

        # Раскладываем обратно по пакетам.
        _apply(buf, cli_map, bytes(cli))
        _apply(buf, srv_map, bytes(srv))

        lines.append(
            "  %s:%d <-> %s:%d: ident %s -> %s, resp %d Б -> %d Б, "
            "key_c %s, key_s %s"
            % (_addr(cli_dir[0]), cli_dir[1], _addr(cli_dir[2]), cli_dir[3],
               "***", SYNTH_IDENT.decode(),
               len(SYNTH_RESP), len(SYNTH_RESP),
               key_c_new.hex(), key_s_new.hex()))

    target = out_path or path
    with open(target, "wb") as f:
        f.write(bytes(buf))
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--in", dest="src", required=True, help="файл записи")
    ap.add_argument("--out", dest="dst", help="куда записать (по умолчанию — "
                                              "на место исходника)")
    ap.add_argument("--report", action="store_true",
                    help="показать, что именно заменено")
    args = ap.parse_args()
    lines = sanitize_file(args.src, args.dst)
    if args.report:
        print("синтезировано: %s" % (args.dst or args.src))
        for line in lines:
            print(line)
        if not lines:
            print("  рукопожатий с ident/resp не найдено — файл не тронут")


if __name__ == "__main__":
    main()
