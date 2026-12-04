#!/usr/bin/env python3
"""Как устроен resp: что в нём постоянно для аккаунта, а что — за сессию.

Две известные сессии одного аккаунта (27.11):
  S1: resp=351bf95a0de07e4bbec76f52bd32505916a8fa3a37363830
      srand=6d18569c91080d029391f40066e4f4ce  crand=?
      key_c=6c765cb7481213d677aeefddad1ab8ae
  S2: resp=99b5bb02ef7a7cf9a3ae2d599cb0c65916a8fa3a37363830
      srand=db6f5b84c67442cf5414f2ffc13a9bc5  crand=?
      key_c=b23cf8bfb3929930a81b4d87ed36418c

Проверяем, из чего выводится resp[0:16] (сессионная часть) и resp[16:24]
(постоянная для аккаунта).
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402

IDENT = b"000000001"
TOKEN = b"30000263f56a71582569bb6cfe69bb6d0ez"


def hm(k, m):
    return hmac.new(k, m, hashlib.md5).digest()


def md5(x):
    return hashlib.md5(x).digest()


def sessions(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        bd = {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    else:
        segs, _ = collect_pcap(path)
        bd = {k: reassemble_pcap(v)[1] for k, v in segs.items()}
    out = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 13 or cli[0] != 0x03:
            continue
        l1 = cli[12]
        if l1 == 0 or 13 + l1 > len(cli):
            continue
        srv = bd.get((b, bp, a, ap), b"")
        i = srv.find(b"\x02\x12\x10")
        if i < 0:
            continue
        srand = srv[i + 3:i + 19]
        # crand = расшифрованный клиентский поток: нужен ключ; берём из
        # эталонного ключа этой сессии
        out.append({"ident": cli[3:12], "resp": cli[13:13 + l1], "srand": srand,
                    "srv": srv, "cli": cli})
    return out


def main():
    s1 = sessions("examples/capture1.pcapng")[0]
    s2 = sessions("examples/session/capture_1795785005.pcap")[0]
    print("S1 resp=%s" % s1["resp"].decode())
    print("S1 srand=%s" % s1["srand"].hex())
    print("S2 resp=%s" % s2["resp"].decode())
    print("S2 srand=%s" % s2["srand"].hex())
    const = s1["resp"][32:]
    print("постоянный хвост: %s | %s" % (const, s2["resp"][32:]))
    assert s1["resp"][32:] == s2["resp"][32:]
    const_b = bytes.fromhex(const.decode())
    print("=> хвост 8 байт ОДИНАКОВ в обеих сессиях\n")

    # --- что даёт постоянный хвост?
    print("### постоянный хвост (8 байт) — от чего он?")
    cands = {
        "md5(ident)[:8]": md5(IDENT)[:8],
        "const": const_b,
        "md5(ident)[8:]": md5(IDENT)[8:],
        "md5(ident)[:16][:8]": md5(IDENT)[:8],
        "md5(token)[:8]": md5(TOKEN)[:8],
        "md5(token)[8:16]": md5(TOKEN)[8:16],
        "md5(token)[16:24]": md5(TOKEN)[16:24],
        "md5(ident+token)[:8]": md5(IDENT + TOKEN)[:8],
        "md5(ident+token)[8:16]": md5(IDENT + TOKEN)[8:16],
        "token[:8]": TOKEN[:8],
        "token[-8:]": TOKEN[-8:],
        "hmac(ident,token)[:8]": hm(IDENT, TOKEN)[:8],
        "hmac(ident,token)[8:16]": hm(IDENT, TOKEN)[8:16],
        "md5(md5(ident))[:8]": md5(md5(IDENT))[:8],
    }
    for n, v in cands.items():
        if v == const_b:
            print("  *** СОВПАЛО: %s" % n)
    print("  md5(ident)=%s" % md5(IDENT).hex())
    print("  md5(token)=%s" % md5(TOKEN).hex())
    print("  md5(ident+token)=%s" % md5(IDENT + TOKEN).hex())

    # --- сессионная часть resp[0:16]
    print("\n### сессионная часть resp[0:16] — от чего она?")
    for label, s in (("S1", s1), ("S2", s2)):
        head = bytes.fromhex(s["resp"][:32].decode())
        srand = s["srand"]
        tests = {
            "md5(srand)": md5(srand),
            "md5(srand+ident)": md5(srand + IDENT),
            "md5(ident+srand)": md5(IDENT + srand),
            "hmac(ident,srand)": hm(IDENT, srand),
            "hmac(srand,ident)": hm(srand, IDENT),
            "md5(srand+srand)": md5(srand + srand),
            "md5(srand.hex())": md5(srand.hex().encode()),
        }
        for n, v in tests.items():
            if v[:16] == head:
                print("  %s: *** СОВПАЛО %s" % (label, n))
        print("  %s: head=%s md5(srand)=%s" % (label, head.hex(), md5(srand).hex()))

    # --- общий перебор: resp[0:16] = f(srand, ident) для обеих сессий
    print("\n### совместный перебор формулы для resp[0:16]")
    forms = {}
    for s in (s1, s2):
        pass
    atoms = {"ident": IDENT, "srand": None}
    # формулы: md5/hmac от пар константа+переменная
    consts = [b"", IDENT, TOKEN, b"\x00", b"000000001"]
    for c in consts:
        for order in (0, 1):
            ok = True
            for s in (s1, s2):
                sr = s["srand"]
                msg = (c + sr) if order == 0 else (sr + c)
                if md5(msg)[:16] != bytes.fromhex(s["resp"][:32].decode()):
                    ok = False
                    break
            if ok:
                print("  *** СОВПАЛО: md5(%s+srand)" % (c or "пусто"))
    print("  (если пусто — формула не md5 от srand)")


if __name__ == "__main__":
    main()
