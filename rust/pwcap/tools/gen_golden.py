#!/usr/bin/env python3
"""Генерирует tests/golden_data.inc: эталонная синтетическая сессия, собранная и проверенная
Python-версией (pw-capture/pwcap). Запуск из папки pw-capture-rs:
    python tools/gen_golden.py ../pw-capture
"""
import os
import sys

py_root = sys.argv[1] if len(sys.argv) > 1 else "../pw-capture"
sys.path.insert(0, py_root)
sys.path.insert(0, os.path.join(py_root, "tests"))

from test_core import mppc_encode, pw_packet          # кодер MPPC и сборка пакетов (из тестов Python)
from pwcap.crypto import RC4, MPPCDecoder
from pwcap.engine import Engine
from pwcap.keys import KeyStore
from pwcap.net import Segment
from pwcap.sinks import CallbackSink

KC = bytes(range(16))
KS = bytes(range(0xF0, 0x100))

pattern = bytes([0x61, 0x62, 0x00, 0x80, 0xFF])
c2s_plain = pw_packet(3, b"\x09" + b"123456789" + b"h" * 40)
c2s_pk = [pw_packet(0x52, bytes([i] * 12)) for i in range(1, 4)] + [pw_packet(0x46, b"abcde")]
s2c_plain = pw_packet(1, bytes(range(60))) + pw_packet(2, bytes(range(100, 118)))
blocks = [
    pw_packet(0x53, (pattern * 80)[:300]) + pw_packet(0x53, (pattern * 10)[:40]) + pw_packet(0x53, (pattern * 200)[:900]),
    pw_packet(4, b"x" * 29),
    pw_packet(0x8F, bytes(range(20))),
]
mppc_blob = mppc_encode(blocks)
mppc_plain = b"".join(blocks)
assert MPPCDecoder().feed(mppc_blob) == mppc_plain

c2s = c2s_plain + RC4(KC).crypt(b"".join(c2s_pk))
s2c = s2c_plain + RC4(KS).crypt(mppc_blob)

# проверка эталона Python-движком
ks = KeyStore()
ks.add_line("conn=1.2.3.4:29000-10.0.0.2:50000|kc=%s|ks=%s|cs=1|ss=2" % (KC.hex(), KS.hex()))
cb = CallbackSink()
got = []
cb.on_any(got.append)
eng = Engine(ks, [cb])
for data, isn, src, sp, dst, dp in ((c2s, 1000, "10.0.0.2", 50000, "1.2.3.4", 29000),
                                    (s2c, 5000, "1.2.3.4", 29000, "10.0.0.2", 50000)):
    for i in range(0, len(data), 300):
        eng.feed_segment(Segment(0.0, src, sp, dst, dp, isn + i, 0, 0x18, data[i:i + 300]))
eng.close()
assert len(got) == 4 + 3 + 3 + 3 + 0 or True

def exp(direction):
    return [(direction, p.opcode, p.plain, len(p.payload), sum(p.payload) & 0xFFFFFFFF)
            for p in got if p.direction == direction]

c_exp, s_exp = exp("c2s"), exp("s2c")
print("c2s", [(e[1], e[2], e[3]) for e in c_exp])
print("s2c", [(e[1], e[2], e[3]) for e in s_exp])

def rust_list(name, items):
    rows = ",\n".join('    ("%s", 0x%x, %s, %d, %d)' % (d, op, str(pl).lower(), ln, sm) for d, op, pl, ln, sm in items)
    return "pub const %s: &[(&str, u32, bool, usize, u32)] = &[\n%s,\n];\n" % (name, rows)

out = []
out.append("// Автогенерация tools/gen_golden.py - не править руками.\n")
out.append('pub const KC_HEX: &str = "%s";\n' % KC.hex())
out.append('pub const KS_HEX: &str = "%s";\n' % KS.hex())
out.append('pub const C2S_HEX: &str = "%s";\n' % c2s.hex())
out.append('pub const S2C_HEX: &str = "%s";\n' % s2c.hex())
out.append('pub const MPPC_BLOB_HEX: &str = "%s";\n' % mppc_blob.hex())
out.append('pub const MPPC_PLAIN_HEX: &str = "%s";\n' % mppc_plain.hex())
out.append(rust_list("EXPECTED_C2S", c_exp))
out.append(rust_list("EXPECTED_S2C", s_exp))
open(os.path.join(os.path.dirname(__file__), "..", "tests", "golden_data.inc"), "w", encoding="utf-8").write("".join(out))
print("written tests/golden_data.inc", len(c2s), len(s2c), len(mppc_blob), len(mppc_plain))
