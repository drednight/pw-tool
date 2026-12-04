#!/usr/bin/env python3
"""Режим `0x451` (токенное подключение к игровому серверу): структура и ключ.

УСТАНОВЛЕНО (проверено на эталонных сессиях S1/S2 и на текущей записи):

 1. Клиент в режиме `0x451` шлёт ОТКРЫТЫМ первый пакет (49 байт):
        84 51 2e | <WID:4> | 09 2c 79 81 | <01|02 00 00 00> | <id> 20 | <32 байта>
    `2e` = 46 = длина остатка (3 + 46 = 49). Признак режима — байты `84 51`.

 2. Ключ режима `0x451` — ТОТ ЖЕ, что и в классическом режиме (ключ сессии).
    Доказательство: у всех 16 токенных соединений и у классического соединения
    одна и та же пара «шифротекст → открытый текст» в начале потока.

 3. Ключ сессии = HMAC-MD5(ident, resp || srand)
      ident = "000000001" (тот же аккаунт);
      srand = 16 байт из открытого `02 12 10 <16>` сервера;
      resp  = 48 ASCII hex-символов = 24 байта, структура:
              [16 байт — меняются от сессии к сессии]
              [ 8 байт — постоянны для аккаунта: 16a8fa3a37363830]
              Первые 16 байт — не «токен сервера входа», а ключевой материал
              сессии; формула от известных величин не выводится, нужен пароль
              клиента (или готовое значение `resp`).

 4. Порядок обмена на проводе (подтверждено по таймлайну эталона):
      сервер → 62-байтное приветствие `01 3c 10 ...`
      клиент → `03 41 <len> <ident> <resp> 02 04 ff ff ff ff`   (открытым)
      сервер → `02 12 10 <srand16>`                               (открытым)
      клиент → зашифрованное `02 12 10 <crand16>` и дальше GNET
    Значит `resp` считается ДО того, как клиент узнал `srand`.

Скрипт:
  * разбирает запись, классифицирует соединения;
  * восстанавливает keystream по известному открытому тексту;
  * проверяет производные ключи-кандидаты;
  * с --resp проверяет ключ и расшифровывает поток.

Полная проверка кандидата `resp` со строгим MPPC — в tools/resp_try.py.

    python3 tools/token_mode.py PWtool/Записи/.../запись.pcap
    python3 tools/token_mode.py PWtool/Записи/.../запись.pcap --resp <hex48>
"""
import argparse
import hashlib
import hmac
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

MAGIC = bytes.fromhex("092c7981")
TOKEN_MODE = bytes.fromhex("8451")
IDENT = b"000000001"
ACCOUNT_TAIL = "16a8fa3a37363830"
MAX_TYPE = 0x000FFFFF


# ---------------------------------------------------------------- крипто
def rc4_ks(key, n):
    s = list(range(256))
    j = 0
    kl = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % kl]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        si = s[i]
        j = (j + si) & 0xFF
        sj = s[j]
        s[i], s[j] = sj, si
        out.append(s[si + sj & 0xFF])
    return bytes(out)


def hm(key, msg):
    return hmac.new(key, msg, hashlib.md5).digest()


# ---------------------------------------------------------------- GNET
def cuint(buf, p):
    """Целое с переменной длиной — как в rust/src/gnet.rs (`cuint`)."""
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return (((b & 0x1F) << 16) | (buf[p + 1] << 8) | buf[p + 2]), p + 3
    return ((((b & 0x0F) << 24) | (buf[p + 1] << 16)
             | (buf[p + 2] << 8) | buf[p + 3]), p + 4)


def chain(buf, limit=None):
    """Разбор цепочки GNET: (пакетов, покрытие, магий, список)."""
    p = 0
    n = 0
    cov = 0
    mg = 0
    items = []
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
        items.append((p, t, q2, e))
        cov = e
        p = e
        if limit and n >= limit:
            break
    return n, cov, mg, items


# ---------------------------------------------------------------- запись
def load(path):
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    return bd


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


def classify(bd):
    """-> (classic, tokens) где classic = (key, cli, srv), tokens = список."""
    classic = None
    tokens = []
    for k, cli in bd.items():
        if k[3] != 29000 or k[1] == 29000:
            continue
        srv = bd.get((k[2], 29000, k[0], k[1]), b"")
        if len(cli) > 49 and cli[0:2] == TOKEN_MODE:
            tokens.append((k, cli, srv))
        elif len(cli) > 20 and cli[0:2] != b"\x03\x41":
            if classic is None or len(cli) > len(classic[1]):
                classic = (k, cli, srv)
    return classic, tokens


def keystream_oracle(tokens, classic):
    """Восстанавливаем keystream клиента по известному открытому тексту.

    Известные маркеры:
      * токенный поток: первый зашифрованный пакет = `46 05 <WID> 00`;
      * классический поток: первый зашифрованный пакет = `02 12 10 <crand>`.
    """
    ks = {}
    # 1) из токенных потоков: plaintext[0:2] = 46 05, plaintext[2:6] = WID
    for k, cli, srv in tokens:
        wid = cli[3:7]
        ct = cli[client_prefix(cli):]
        for i, b in enumerate(bytes.fromhex("4605") + wid):
            v = ct[i] ^ b
            if ks.get(i, v) != v:
                raise SystemExit("противоречие в keystream на позиции %d" % i)
            ks[i] = v
    # 2) из классического потока: plaintext[0:3] = 02 12 10
    if classic:
        _k, cli, srv = classic
        ct = cli[client_prefix(cli):]
        for i, b in enumerate(bytes.fromhex("021210")):
            v = ct[i] ^ b
            if ks.get(i, v) != v:
                raise SystemExit("противоречие: классический и токенный потоки "
                                 "разошлись на позиции %d" % i)
            ks[i] = v
    return ks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--resp", help="resp текущей сессии (48 hex-символов)")
    ap.add_argument("--srand", help="srand текущей сессии (32 hex)")
    args = ap.parse_args()

    bd = load(args.pcap)
    classic, tokens = classify(bd)

    print("=" * 72)
    print("1. СОЕДИНЕНИЯ")
    print("=" * 72)
    for k, cli, srv in sorted(tokens, key=lambda t: t[0]):
        body = cli[3:49]
        print("  0x451  %s:%-6d -> %s:%-6d  WID=%s  magic=%s  mode=%s  id=%02x len=%02x  "
              "токен=%d байт (уникален для соединения)"
              % (k[0], k[1], k[2], k[3], body[0:4].hex(), body[4:8].hex(),
                 body[8:12].hex(" "), body[12], body[13], 32))
    if classic:
        k, cli, srv = classic
        print("  classic %s:%-6d -> %s:%-6d  клиент=%d байт, сервер=%d байт"
              % (k[0], k[1], k[2], k[3], len(cli), len(srv)))
        i = srv.find(b"\x02\x12\x10")
        if i >= 0:
            print("         открытый `02 12 10 <16>` = %s" % srv[i + 3:i + 19].hex())

    print()
    print("=" * 72)
    print("2. KEYSTREAM: общий для всех соединений сессии")
    print("=" * 72)
    ks = keystream_oracle(tokens, classic)
    print("  keystream клиента (известные байты): %s"
          % " ".join("%02x" % ks[i] for i in sorted(ks)))
    if classic:
        k, cli, srv = classic
        cpre = client_prefix(cli)
        print("  классический поток, расшифровано на %d байт: %s"
              % (len(ks), bytes(cli[cpre + i] ^ ks[i] for i in sorted(ks)).hex(" ")))
        print("     -> `02 12 10` = служебное сообщение GNET (type 2, len 18),")
        print("        ровно такое же, как на сервере.")
    for k, cli, srv in tokens[:2]:
        wid = cli[3:7]
        cpre = client_prefix(cli)
        print("  токенный поток %s:%d, расшифровано: %s  (type 0x46 len 5 = WID)"
              % (k[0], k[1],
                 bytes(cli[cpre + i] ^ ks[i] for i in sorted(ks)).hex(" ")))

    print()
    print("=" * 72)
    print("3. КЛЮЧ")
    print("=" * 72)
    srand = None
    if classic:
        _k, cli, srv = classic
        i = srv.find(b"\x02\x12\x10")
        if i >= 0:
            srand = srv[i + 3:i + 19]
    if args.srand:
        srand = bytes.fromhex(args.srand)
    print("  формула: key_c = HMAC-MD5(ident, resp || srand)")
    print("  ident  = %r" % IDENT)
    print("  srand  = %s" % (srand.hex() if srand else "не найден"))
    if args.resp:
        resp = args.resp.encode()
        key = hm(IDENT, resp + srand)
        ks2 = rc4_ks(key, 64)
        ok = all(ks2[i] == v for i, v in ks.items())
        print("  resp   = %s" % args.resp)
        print("  key_c  = %s" % key.hex())
        print("  проверка по keystream: %s" % ("СОВПАЛО" if ok else "НЕ СОВПАЛО"))
        if not ok:
            raise SystemExit("ключ не подходит")
        decrypt_all(classic, tokens, key)
        return

    print("  resp   = НЕИЗВЕСТЕН в этой записи")
    print("     структура resp (48 hex = 24 байта):")
    print("        [16 байт — меняются от сессии к сессии]")
    print("        [ 8 байт — постоянны для аккаунта: %s]" % ACCOUNT_TAIL)
    print("     пакет входа (`03 41 <ident> <resp>`) ушёл ДО начала записи:")
    print("     в записи нет ни SYN этого соединения, ни его первых байт.")
    print("  => ключ вычислим, как только известен resp.")

    print()
    print("  проверенные кандидаты (все без совпадений):")
    cands = build_candidates(srand)
    for name, key in cands:
        k2 = rc4_ks(key, 64)
        if all(k2[i] == v for i, v in ks.items()):
            print("    *** СОВПАЛО: %s -> %s" % (name, key.hex()))
            return
    print("    %d кандидатов (resp из эталонных сессий, srand из эталона," % len(cands))
    print("    md5/hmac от ident/токена/srand/магии/WID) — совпадений нет.")


def build_candidates(srand_cur):
    """Кандидаты ключа из всего, что известно."""
    out = []
    if srand_cur is None:
        return out
    ref_resps = [
        ("resp сессии 27.11 (эталон)", b"99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830"),
        ("resp сессии 27.11 (capture1)", b"351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830"),
    ]
    for name, resp in ref_resps:
        out.append(("HMAC(ident, %s||srand)" % name, hm(IDENT, resp + srand_cur)))
        out.append(("HMAC(ident, srand||%s)" % name, hm(srand_cur + resp)))
    atoms = {
        "ident": IDENT,
        "srand": srand_cur,
        "token": b"30000263f56a71582569bb6cfe69bb6d0ez",
        "magic": MAGIC,
        "tail": bytes.fromhex(ACCOUNT_TAIL),
        "wid_b": bytes.fromhex("7b60e130"),
        "wid_a": bytes.fromhex("0013ced1"),
    }
    for an, a in atoms.items():
        for bn, b in atoms.items():
            out.append(("HMAC(%s,%s)" % (an, bn), hm(a, b)))
            out.append(("MD5(%s+%s)" % (an, bn), hashlib.md5(a + b).digest()))
    return out


def decrypt_all(classic, tokens, key):
    """Расшифровка найденным ключом."""
    print()
    print("=" * 72)
    print("4. РАСШИФРОВКА")
    print("=" * 72)
    for k, cli, srv in tokens:
        cpre = client_prefix(cli)
        enc = cli[cpre:]
        ks = rc4_ks(key, len(enc))
        dec = bytes(a ^ b for a, b in zip(enc, ks))
        n, cov, mg, _ = chain(dec)
        print("  0x451 %s:%-6d -> %s:%-6d: цепочка GNET %d пакетов, "
              "магий %d, покрытие %d из %d"
              % (k[0], k[1], k[2], k[3], n, mg, cov, len(dec)))
    if classic:
        k, cli, srv = classic
        cpre = client_prefix(cli)
        enc = cli[cpre:]
        ks = rc4_ks(key, len(enc))
        dec = bytes(a ^ b for a, b in zip(enc, ks))
        n, cov, mg, _ = chain(dec)
        print("  classic %s:%-6d -> %s:%-6d: цепочка GNET %d пакетов, "
              "магий %d, покрытие %d из %d"
              % (k[0], k[1], k[2], k[3], n, mg, cov, len(dec)))
        print("     начало: %s" % dec[:48].hex(" "))


if __name__ == "__main__":
    main()
