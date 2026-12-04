#!/usr/bin/env python3
"""crand против resp: из чего состоит resp?

Известны две сессии одного аккаунта:
  S1: resp=351bf95a0de07e4bbec76f52bd325059 | 16a8fa3a37363830
      srand=6d18569c91080d029391f40066e4f4ce  key_c=6c765cb7481213d677aeefddad1ab8ae
  S2: resp=99b5bb02ef7a7cf9a3ae2d599cb0c659 | 16a8fa3a37363830
      srand=db6f5b84c67442cf5414f2ffc13a9bc5  key_c=b23cf8bfb3929930a81b4d87ed36418c

Проверяем, не является ли 16-байтная часть resp производной от crand
(клиентского `02 12 10`), и откуда берётся постоянный хвост.
"""
import hashlib
import hmac
import itertools
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402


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


def hd(b):
    return hashlib.md5(b).hexdigest()


def hm(k, m):
    return hmac.new(k, m, hashlib.md5).hexdigest()


def grab(path, key_c_hex):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        bd = {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    else:
        segs, _ = collect_pcap(path)
        bd = {k: reassemble_pcap(v)[1] for k, v in segs.items()}
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 13 or cli[0] != 0x03:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        i = srv.find(b"\x02\x12\x10")
        srand = srv[i + 3:i + 19]
        # зашифрованная часть клиента: после пакета входа (2+len)
        enc = cli[2 + cli[1]:]
        dec = rc4(bytes.fromhex(key_c_hex), enc)
        # ищем первый пакет `02 12 10`
        j = dec.find(b"\x02\x12\x10")
        crand = dec[j + 3:j + 19] if j >= 0 else b""
        return {"resp": cli[13:13 + cli[12]].decode(), "srand": srand,
                "crand": crand, "dec_head": dec[:40].hex(" "), "cli": cli, "srv": srv}
    return None


def main():
    S1 = grab("examples/capture1.pcapng", "6c765cb7481213d677aeefddad1ab8ae")
    S2 = grab("examples/session/capture_1795785005.pcap", "b23cf8bfb3929930a81b4d87ed36418c")
    for nm, S in (("S1", S1), ("S2", S2)):
        print("%s resp=%s" % (nm, S["resp"]))
        print("   srand = %s" % S["srand"].hex())
        print("   crand = %s" % S["crand"].hex())
        print("   dec head = %s" % S["dec_head"])

    head1 = bytes.fromhex(S1["resp"][:32])
    head2 = bytes.fromhex(S2["resp"][:32])
    tail = bytes.fromhex(S1["resp"][32:])
    print("\nхвост: %s" % tail.hex())

    # перебор: head = f(crand, srand, ident)
    atoms1 = {"ident": b"000000001", "srand": S1["srand"], "crand": S1["crand"],
              "resp_tail": tail, "empty": b""}
    atoms2 = {"ident": b"000000001", "srand": S2["srand"], "crand": S2["crand"],
              "resp_tail": tail, "empty": b""}
    names = sorted(atoms1)
    hits = []
    for a, b in itertools.product(names, repeat=2):
        for fn in ("md5", "hmac_a_b", "hmac_b_a", "sha1"):
            ok = True
            for atoms, head in ((atoms1, head1), (atoms2, head2)):
                x, y = atoms[a], atoms[b]
                if fn == "md5":
                    v = hashlib.md5(x + y).digest()
                elif fn == "sha1":
                    v = hashlib.sha1(x + y).digest()[:16]
                elif fn == "hmac_a_b":
                    v = hmac.new(x, y, hashlib.md5).digest()
                else:
                    v = hmac.new(y, x, hashlib.md5).digest()
                if v[:16] != head:
                    ok = False
                    break
            if ok:
                hits.append((fn, a, b))
                print("  *** head = %s(%s,%s)" % (fn, a, b))
    if not hits:
        print("  head не выводится из crand/srand простыми формулами")

    # постоянный хвост: перебор
    print("\nхвост: перебор")
    for nm, S in (("S1", S1), ("S2", S2)):
        for src, v in (("crand", S["crand"]), ("srand", S["srand"])):
            for fn, cand in (("md5", hashlib.md5(v).digest()),
                             ("md5(ident+x)", hashlib.md5(b"000000001" + v).digest()),
                             ("hmac(ident,x)", hmac.new(b"000000001", v, hashlib.md5).digest()),
                             ("md5(x+ident)", hashlib.md5(v + b"000000001").digest())):
                if cand[8:16] == tail or cand[:8] == tail:
                    print("  *** %s %s %s" % (nm, src, fn))


if __name__ == "__main__":
    main()
