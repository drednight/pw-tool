#!/usr/bin/env python3
"""Синтетическая проверка пути `0x451` в production-декодере.

Задача: доказать, что декодер умеет расшифровывать ТОКЕННЫЙ поток
(`84 51 …` + зашифрованное) по ключу сессии, полученному из рукопожатия
классического соединения.

Реальной записи с токенными потоками и рукопожатием в одном файле пока нет
(в записи 2026-12-02 рукопожатия нет, а в записи 2026-12-03 токенных
соединений нет), поэтому собираем такой файл сами:

  * берём реальную запись 2026-12-03 (в ней есть рукопожатие и ключ);
  * добавляем в неё синтетическое соединение к «игровому серверу»:
      клиент → 49 байт открытого заголовка `84 51 2e | WID | 09 2c 79 81 | …`
                + RC4(key_c) от `46 05 <WID> 00` и настоящих GNET-пакетов;
      сервер → настоящее приветствие (62 байта)
                + реальный шифротекст той же сессии (RC4(key_s) от MPPC);
  * ждём, что декодер расшифрует ОБА соединения: классическое — по
    рукопожатию, токенное — по ключу из кэша.

    python3 tools/make_token_test.py            # собрать и проверить
"""
import os
import socket
import struct
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import parse_ip, parse_tcp, read_pcap, strip_link  # noqa: E402
from resp_try import rc4  # noqa: E402

REAL = "/home/user/pw-tool/PWtool/Записи/2026-12-03_14-23-49/запись.pcap"
OUT_DIR = "/tmp/token_test"
WID = bytes.fromhex("7b60e130")
SRV = "92.38.244.116"
SRV_IP = socket.inet_aton(SRV)
CLIENT_IP = socket.inet_aton("192.168.1.100")
CLIENT_PORT = 63950


# ------------------------------------------------------------------ pcap
def write_pcap(path, packets):
    """packets: [(ts, raw_ip_bytes)] -> pcap (linktype 101, big-endian)."""
    with open(path, "wb") as f:
        f.write(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 101))
        for ts, pkt in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            f.write(struct.pack(">IIII", sec, usec, len(pkt), len(pkt)))
            f.write(pkt)


def ip_tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    """Сырой IPv4/TCP пакет."""
    doff = 20
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, (doff // 4) << 4, flags, 8192, 0, 0)
    tcp += payload
    total = 20 + len(tcp)
    ip = struct.pack(">BBHHHBBH", 0x45, 0, total, 0x1234, 0x4000, 64, 6, 0)
    ip += src + dst
    csum = 0
    for i in range(0, 20, 2):
        csum += (ip[i] << 8) | ip[i + 1]
    while csum >> 16:
        csum = (csum & 0xFFFF) + (csum >> 16)
    csum = ~csum & 0xFFFF
    ip = ip[:10] + struct.pack(">H", csum) + ip[12:]
    return ip + tcp


FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def chunks(data, size=1400):
    """Нарезать поток на сегменты, как это делает реальный TCP."""
    return [data[i:i + size] for i in range(0, len(data), size)] or [b""]


def read_real():
    """-> (пакеты реальной записи, поток клиента, поток сервера) — по соединению
    с пакетом входа `03 41`, а не по всем сразу."""
    lt, pkts = read_pcap(REAL)
    out = []
    per = {}
    for ts, raw in pkts:
        ip = strip_link(lt, raw)
        if ip is None:
            continue
        pi = parse_ip(ip)
        if pi is None:
            continue
        src, dst, proto, body = pi
        if proto != 6:
            continue
        t = parse_tcp(body)
        if t is None:
            continue
        sport, dport, seq, ack, flags, payload = t
        if 29000 not in (sport, dport):
            continue
        out.append((ts, raw))
        # ключ соединения не зависит от направления
        key = tuple(sorted([(src, sport), (dst, dport)]))
        cli, srv = per.setdefault(key, [bytearray(), bytearray()])
        if dport == 29000:
            cli += payload
        else:
            srv += payload
    # берём соединение, где клиент начал с `03 41`
    for key, (cli, srv) in per.items():
        if cli[:2] == b"\x03\x41":
            return out, bytes(cli), bytes(srv)
    raise SystemExit("соединение с пакетом входа не найдено")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    real, cli_pl, srv_ct = read_real()   # read_real отдаёт (пакеты, клиент, сервер)

    # --- ключи сессии берём из присланного разбора ---
    kc = bytes.fromhex("bd1c366168c435677f9d9a540f6a97ba")
    ks = bytes.fromhex("18596e316de4abaddb76945ac659991a")

    # --- открытая часть сервера: настоящее приветствие (62 байта) ---
    greet = srv_ct[:62]
    assert greet[:3] == b"\x01\x3c\x10", greet[:3].hex()
    # У классического соединения после приветствия идёт ОТКРЫТАЯ `02 12 10 <srand>`
    # (20 байт), и только потом — шифротекст. У токенного соединения открытой
    # части после приветствия нет, поэтому берём шифротекст с offset 82.
    assert srv_ct[62:65] == b"\x02\x12\x10", srv_ct[62:65].hex()
    srv_enc = srv_ct[82:]
    assert srv_enc, "нет зашифрованной части сервера"

    # --- открытая часть клиента: 49 байт заголовка токена ---
    hdr = bytes.fromhex("8451 2e".replace(" ", "")) + WID
    hdr += bytes.fromhex("092c7981") + bytes.fromhex("02000000") + bytes([0x29, 0x20])
    hdr += bytes(range(0x20))  # 32 байта «токена» — произвольные
    assert len(hdr) == 49, len(hdr)

    # --- plaintext клиента: `46 05 <WID> 00` + настоящие GNET-пакеты ---
    cli_ct = cli_pl[67:]  # отбрасываем открытый логин (67 байт)
    cpl = rc4(kc, cli_ct)  # расшифровываем — это тот же ключ сессии
    assert cpl[:3] == b"\x02\x12\x10", cpl[:3].hex()
    body = cpl[19:]  # отбрасываем `02 12 10 <crand>`
    plain = bytes.fromhex("4605") + WID + b"\x00" + body
    cli_enc = rc4(kc, plain)

    # --- собираем пакеты токенного соединения ---
    cseq, sseq = 1000, 5000
    t0 = real[0][0] + 60.0
    pkts = []
    pkts.append((t0, ip_tcp(CLIENT_IP, SRV_IP, CLIENT_PORT, 29000, cseq, 0, SYN)))
    pkts.append((t0 + 0.001, ip_tcp(SRV_IP, CLIENT_IP, 29000, CLIENT_PORT, sseq, cseq + 1, SYN | ACK)))
    pkts.append((t0 + 0.002, ip_tcp(CLIENT_IP, SRV_IP, CLIENT_PORT, 29000, cseq + 1, sseq + 1, ACK)))
    # клиент шлёт открытый заголовок и зашифрованную часть
    cseq += 1
    pkts.append((t0 + 0.05, ip_tcp(CLIENT_IP, SRV_IP, CLIENT_PORT, 29000,
                                   cseq, sseq + 1, PSH | ACK, hdr)))
    cseq += len(hdr)
    for i, part in enumerate(chunks(cli_enc)):
        pkts.append((t0 + 0.06 + i * 0.001, ip_tcp(CLIENT_IP, SRV_IP, CLIENT_PORT, 29000,
                                                   cseq, sseq + 1, PSH | ACK, part)))
        cseq += len(part)
    # сервер шлёт приветствие и зашифрованную часть
    sseq += 1
    pkts.append((t0 + 0.10, ip_tcp(SRV_IP, CLIENT_IP, 29000, CLIENT_PORT,
                                   sseq, cseq, PSH | ACK, greet)))
    sseq += len(greet)
    for i, part in enumerate(chunks(srv_enc)):
        pkts.append((t0 + 0.11 + i * 0.001, ip_tcp(SRV_IP, CLIENT_IP, 29000, CLIENT_PORT,
                                                   sseq, cseq, PSH | ACK, part)))
        sseq += len(part)

    # 1) токенная запись отдельно (ключ в кэше)
    only = os.path.join(OUT_DIR, "token_only.pcap")
    write_pcap(only, pkts)
    # 2) реальная запись + токенное соединение
    both = os.path.join(OUT_DIR, "real_plus_token.pcap")
    write_pcap(both, sorted(real + pkts, key=lambda p: p[0]))

    # 3) ключи в кэш — для варианта «токенная запись отдельно»
    with open(os.path.join(OUT_DIR, "keys.txt"), "w", encoding="utf-8") as f:
        f.write("# conn=IP:порт-IP:порт | kc,ks=ключ | cs,ss=счётчики | srv=отпечаток\n")
        f.write("conn=%s:29000-%s:%d|kc=%s|ks=%s|cs=0|ss=0|srv=x\n"
                % (SRV, "192.168.1.100", CLIENT_PORT, kc.hex(), ks.hex()))

    print("собрано:")
    print("  %s — только токенное соединение (%d пакетов)" % (only, len(pkts)))
    print("  %s — реальная запись + токенное соединение (%d пакетов)" % (both, len(real) + len(pkts)))
    print("  ключи для варианта «только токен»: %s/keys.txt" % OUT_DIR)
    print()
    print("ожидание:")
    print("  * token_only: декодер берёт ключ из кэша (Align::Fresh, пропуск 0)")
    print("  * real_plus_token: классическое соединение — по рукопожатию,")
    print("    токенное — по тому же ключу из кэша")
    return 0


if __name__ == "__main__":
    sys.exit(main())
