#!/usr/bin/env python3
"""Готова ли запись к декодированию?

Программа смотрит запись глазами и отвечает на вопрос «хватит ли этой
записи» и «что именно из неё расшифруется».

Ключ сессии восстанавливается из открытого пакета входа
`03 41 <ident> <resp>` (и `resp`, и `srand` идут открытым текстом), поэтому
классическое соединение расшифровывается полностью. Токенные соединения
`0x451` и соединения, начатые с середины шифротекста, расшифровываются тем же
ключом — но ключ должен быть известен (из рукопожатия в этой же записи или из
кэша ключей).

    python3 tools/decode_ready.py <запись.pcap> [запись2 ...]
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402

TOKEN_PREFIX = b"\x84\x51"


def load(path):
    """-> {ключ соединения: байты потока клиент->сервер}."""
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        return {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    segs, _ = collect_pcap(path)
    return {k: reassemble_pcap(v)[1] for k, v in segs.items()}


def hello_len(buf):
    """Длина открытого приветствия сервера `01 3c 10 ...` (или None)."""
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


def parse_login(buf):
    """-> (ident, resp) из `03 41 <l_id> <ident> <l_resp> <resp>`."""
    if len(buf) < 4 or buf[0] != 0x03 or buf[1] != 0x41:
        return None
    l_id = buf[2]
    at = 3 + l_id
    if len(buf) <= at:
        return None
    l_resp = buf[at]
    end = at + 1 + l_resp
    if len(buf) < end:
        return None
    return buf[3:at], buf[at + 1:end]


def classify(cli):
    """-> вид соединения по клиентскому потоку.

    login — есть пакет входа `03 41`;
    token — открытый заголовок `84 51` (0x451);
    mid   — поток начат с середины шифротекста;
    empty — клиент ничего не прислал (проверка доступности лаунчером).
    """
    if not cli:
        return "empty"
    if parse_login(cli):
        return "login"
    if cli[:2] == TOKEN_PREFIX:
        return "token"
    return "mid"


def report(path):
    bd = load(path)
    print("#" * 74)
    print("#", path)
    print("#" * 74)

    logins, tokens, mids, empties = [], [], [], []
    srand = None
    for k in sorted(bd):
        if k[3] != 29000 or k[1] == 29000:
            continue
        cli = bd[k]
        kind = classify(cli)
        if kind == "login":
            logins.append((k, parse_login(cli)))
        elif kind == "token":
            tokens.append(k)
        elif kind == "mid":
            mids.append(k)
        else:
            empties.append(k)
        # srand лежит в серверном потоке этого же соединения
        srv = bd.get((k[2], 29000, k[0], k[1]), b"")
        n = hello_len(srv) or 0
        if len(srv) >= n + 20 and srv[n:n + 3] == b"\x02\x12\x10":
            srand = srv[n + 3:n + 19]

    print("  соединений на порт 29000: %d" % (len(logins) + len(tokens) + len(mids) + len(empties)))
    print("  из них:")
    print("    пакет входа `03 41`      : %d" % len(logins))
    print("    токен `0x451` (`84 51`)  : %d" % len(tokens))
    print("    поток с середины (шифр)  : %d" % len(mids))
    print("    пустых (клиент молчит)   : %d" % len(empties))
    for k, (ident, resp) in logins:
        print("      %s:%d -> %s  ident=%s  resp=%s"
              % (k[0], k[1], k[2], ident.decode("latin1"), resp.decode("latin1")))
    if srand:
        print("  srand (открытая `02 12 10`): %s" % srand.hex())
    print()

    if not logins:
        if tokens or mids:
            print("  ВЕРДИКТ: КЛЮЧ НЕ ВОССТАНОВИТЬ. Пакета входа `03 41` в записи нет,")
            print("           поэтому ключ сессии взять неоткуда.")
            print("           Но соединения с данными (%d шт.) расшифруются, если"
                  % (len(tokens) + len(mids)))
            print("           положить ключ в кэш: PWtool/Ключи/keys.txt.")
            print("           Пустых соединений (%d шт.) расшифровывать нечего —"
                  % len(empties))
            print("           клиент в них не прислал ни байта.")
            return False
        print("  ВЕРДИКТ: НЕ ГОТОВО. Пакета входа `03 41` в записи нет,")
        print("           поэтому `resp` (а значит и ключ сессии) взять неоткуда.")
        print("           Пароль аккаунта тут не поможет: `resp` — ответ на")
        print("           challenge из приветствия сервера, а приветствия в этой")
        print("           записи тоже нет.")
        print("           Что делать: запустить запись ДО входа в игру (на экране")
        print("           входа/лаунчера), потом запустить игру. Пакет `03 41`")
        print("           пойдёт открытым текстом и попадёт в файл.")
        return False

    print("  ВЕРДИКТ: ГОТОВО. Пакет входа есть — ключ сессии восстановится.")
    print("           Расшифруется %d классическое соединение(й)." % len(logins))
    if tokens:
        print("           Токенных соединений `0x451` в записи: %d —" % len(tokens))
        print("           расшифруются тем же ключом (общий ключ сессии).")
    else:
        print("           Токенных соединений `0x451` в записи НЕТ —" )
        print("           расшифровывать нечего, но и помехи им это не создаёт.")
    if mids:
        print("           Соединений с середины шифротекста: %d — расшифруются" % len(mids))
        print("           тем же ключом (RC4-сдвиг подбирается автоматически).")
    if empties:
        print("           Пустых соединений: %d — клиент в них не прислал ни байта," % len(empties))
        print("           это проверка доступности серверов лаунчером.")
    return True


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    ok = all([report(p) for p in args])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
