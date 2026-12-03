#!/usr/bin/env python3
"""Патч rust/src/gnet.rs: точный учёт открытой (незашифрованной) части потока.

Задача: научить декодер работать с
  * режимом токена `0x451` игрового сервера (открытый заголовок 49 байт,
    зашифрованная часть начинается с него);
  * записью, начавшейся с середины соединения (у классического потока нет
    ни приветствия, ни логина — только `02 12 10 <srand>` от сервера);
  * случаями, когда открытый заголовок НЕ занимает весь TCP-чанк.

Якоря для поиска — только ASCII, чтобы не зависеть от написания комментариев.
"""
import sys

P = "rust/src/gnet.rs"
src = open(P, encoding="utf-8").read()
lines = src.split("\n")


def find(needle, start=0):
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i
    raise SystemExit("НЕ НАЙДЕНО: %r" % needle)


def replace_exact(old, new):
    global src
    if src.count(old) != 1:
        raise SystemExit("НЕ НАЙДЕНО (%d):\n%r" % (src.count(old), old[:200]))
    src = src.replace(old, new, 1)


# ---------------------------------------------------------------- правка строк
# srand: ищем служебное сообщение `02 12 10 <srand16>` в потоке сервера.
i = find("let srand = &sv[1].1[3..19];")
assert "// srand" in lines[i - 2], lines[i - 2]
assert "//" in lines[i - 1], lines[i - 1]
lines[i - 2:i + 1] = [
    "        // srand лежит в служебном сообщении `02 12 10 <srand>`: либо сразу",
    "        // после приветствия `01 3c ...`, либо само по себе (запись началась",
    "        // с середины соединения, приветствия в ней нет).",
    "        let Some(soff) = srand_offset(&sv_buf) else {",
    "            return Err(HANDSHAKE.into());",
    "        };",
    "        let srand = &sv_buf[soff + 3..soff + 19];",
]

src = "\n".join(lines)

# ---------------------------------------------------------------- decode_handshake
replace_exact(
    """        let first = &cli[0].1;
        if first.len() < 13 {
            return Err(HANDSHAKE.into());
        }
""",
    """        // Логин и приветствие могут быть разбиты на несколько TCP-чанков,
        // поэтому работаем со склеенным потоком, а не с первым чанком.
        let cli_buf: Vec<u8> = cli.iter().flat_map(|(_, p)| p.iter().copied()).collect();
        let sv_buf: Vec<u8> = sv.iter().flat_map(|(_, d, _)| d.iter().copied()).collect();
        let first = &cli_buf;
        if first.len() < 13 {
            return Err(HANDSHAKE.into());
        }
""",
)

replace_exact(
    """        let l1 = first[12] as usize;
        if 13 + l1 > first.len() || l1 == 0 {
            return Err(HANDSHAKE.into());
        }
        let ident = &first[3..12];
        let resp = &first[13..13 + l1];
        if sv[1].1.len() < 19 {
            return Err(HANDSHAKE.into());
        }
""",
    """        // `03 41 <l_ident> <ident> <l_resp> <resp> 02 04 ff ff ff ff`
        let l_id = first[2] as usize;
        if l_id == 0 || 3 + l_id >= first.len() {
            return Err(HANDSHAKE.into());
        }
        let l1 = first[3 + l_id] as usize;
        if l1 == 0 || 4 + l_id + l1 > first.len() {
            return Err(HANDSHAKE.into());
        }
        let ident = &first[3..3 + l_id];
        let resp = &first[4 + l_id..4 + l_id + l1];
""",
)

replace_exact(
    """        for (_, p) in &cli[1..] {
            c2s.extend_from_slice(&rc.crypt(p));
        }""",
    """        for (_, p) in encrypted_client_chunks(&cli, client_plain_prefix(&cli_buf)) {
            c2s.extend_from_slice(&rc.crypt(&p));
        }""",
)

replace_exact(
    """        for (_, c, ts) in &sv[2..] {
            let d = rc.crypt(c);
            dec.push(&d);
            time_map.push((dec.out.len(), *ts));
        }""",
    """        for (_, c, ts) in encrypted_chunks(sv, server_plain_prefix(&sv_buf)) {
            let d = rc.crypt(&c);
            dec.push(&d);
            time_map.push((dec.out.len(), ts));
        }""",
)

# ---------------------------------------------------------------- decode_cached
replace_exact(
    """        let enc_srv = enc_server_start(sv);
        let srv_enc = &sv[enc_srv..];
        let Some((srv_base, _, _)) = srv_enc.first() else {
            return Err("нет зашифрованных данных от сервера".into());
        };""",
    """        // Открытая часть считается в БАЙТАХ, а не чанками: приветствие и
        // `02 12 10` могут лежать в одном TCP-чанке с зашифрованными данными.
        let sv_buf: Vec<u8> = sv.iter().flat_map(|(_, d, _)| d.iter().copied()).collect();
        let srv_enc = encrypted_chunks(sv, server_plain_prefix(&sv_buf));
        let Some((srv_base, _, _)) = srv_enc.first() else {
            return Err("нет зашифрованных данных от сервера".into());
        };""",
)

replace_exact(
    """        let enc_cli = enc_client_start(&cli);
        let cli_enc = &cli[enc_cli..];
        let Some((cli_base, _)) = cli_enc.first() else {
            return Err("нет зашифрованных данных от клиента".into());
        };""",
    """        // Клиентский зашифрованный поток начинается после открытой посылки:
        // логина `03 41...` или токена `0x451`.
        let cli_buf: Vec<u8> = cli.iter().flat_map(|(_, p)| p.iter().copied()).collect();
        let cli_enc = encrypted_client_chunks(&cli, client_plain_prefix(&cli_buf));
        let Some((cli_base, _)) = cli_enc.first() else {
            return Err("нет зашифрованных данных от клиента".into());
        };""",
)

replace_exact(
    """        for (_, c, ts) in srv_enc {
            let d = rc.crypt(c);
            dec.push(&d);
            time_map.push((dec.out.len(), *ts));
        }""",
    """        for (_, c, ts) in &srv_enc {
            let d = rc.crypt(c);
            dec.push(&d);
            time_map.push((dec.out.len(), *ts));
        }""",
)

replace_exact(
    """        for (_, p) in cli_enc {
            c2s.extend_from_slice(&rc.crypt(p));
        }""",
    """        for (_, p) in &cli_enc {
            c2s.extend_from_slice(&rc.crypt(p));
        }""",
)

# ---------------------------------------------------------------- проверка логина
replace_exact(
    """        let first = &cli_buf;
        if first.len() < 13 {
            return Err(HANDSHAKE.into());
        }
""",
    """        let first = &cli_buf;
        // Логин всегда начинается с `03 41`. Без этой проверки поток,
        // начатый с середины соединения, ошибочно принимался за логин:
        // `l_id` брался из случайного байта, а дальше «всё сходилось».
        if first.len() < 13 || first[0] != 0x03 || first[1] != 0x41 {
            return Err(HANDSHAKE.into());
        }
""",
)

# ---------------------------------------------------------------- публичные потоки
replace_exact(
    """        let sv = self.server_chunks();
        let start = enc_server_start(&sv);
        let mut out = Vec::new();
        for (_, data, _) in &sv[start..] {
            out.extend_from_slice(data);
        }
        out""",
    """        let sv = self.server_chunks();
        let buf: Vec<u8> = sv.iter().flat_map(|(_, d, _)| d.iter().copied()).collect();
        let prefix = server_plain_prefix(&buf);
        let mut out = Vec::new();
        for (_, d, _) in encrypted_chunks(&sv, prefix) {
            out.extend_from_slice(&d);
        }
        out""",
)

replace_exact(
    """        let cli = self.client_chunks();
        let start = enc_client_start(&cli);
        let mut out = Vec::new();
        for (_, data) in &cli[start..] {
            out.extend_from_slice(data);
        }
        out""",
    """        let cli = self.client_chunks();
        let buf: Vec<u8> = cli.iter().flat_map(|(_, p)| p.iter().copied()).collect();
        let prefix = client_plain_prefix(&buf);
        let mut out = Vec::new();
        for (_, d) in encrypted_client_chunks(&cli, prefix) {
            out.extend_from_slice(&d);
        }
        out""",
)

# ---------------------------------------------------------------- helpers
old_helpers = """fn enc_server_start(sv: &[(u32, Vec<u8>, f64)]) -> usize {
    if sv.is_empty() {
        return 0;
    }
    let hello = &sv[0].1;
    let is_hello = hello.len() >= 4 && hello[0] == 1 && hello[1] == 0x3c;
    if !is_hello {
        return 0;
    }
    if sv.len() >= 2 {
        let s = &sv[1].1;
        // открытая служебная `02 12 10 <srand16>`
        if s.len() >= 4 && s[0] == 2 && s[2] == 0x10 {
            return 2;
        }
    }
    1
}"""

new_helpers = """fn hello_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 26 || buf[0] != 0x01 || buf[1] != 0x3c || buf[2] != 0x10 {
        return None;
    }
    // 19 байт заголовка (`01 3c 10 | <4 id> | <4 нуля> | <8 random>`)
    // и 5 байт `00 01 08 08 00`.
    if buf[19] != 0x00 || buf[20] != 0x01 || buf[21] != 0x08 || buf[22] != 0x08 || buf[23] != 0x00 {
        return None;
    }
    // Дальше ASCII-строка (соль сервера, начинается с `#`), потом `00 00`.
    let mut end = 24;
    while end < buf.len() && buf[end] >= 0x20 && buf[end] < 0x7f {
        end += 1;
    }
    if end < 32 || end + 2 > buf.len() || buf[end] != 0x00 || buf[end + 1] != 0x00 {
        return None;
    }
    Some(end + 2)
}"""

replace_exact(old_helpers, new_helpers)

old_client = """fn enc_client_start(cli: &[(u32, Vec<u8>)]) -> usize {
    let Some((_, f)) = cli.first() else { return 0 };
    let plaintext_token = f.len() >= 2 && f[0] == 0x84 && f[1] == 0x51; // `0x451` игровой сервер
    let plaintext_handshake = !f.is_empty() && (f[0] == 0x03 || f[0] == 0x02); // login `03 41` / `02`
    if plaintext_token || plaintext_handshake {
        1
    } else {
        0
    }
}"""

new_client = """fn client_plain_prefix(buf: &[u8]) -> usize {
    if buf.len() >= 3 && buf[0] == 0x84 && buf[1] == 0x51 {
        return 3 + buf[2] as usize;
    }
    if buf.len() >= 4 && buf[0] == 0x03 && buf[1] == 0x41 {
        let l_id = buf[2] as usize;
        let l_resp_at = 3 + l_id;
        if buf.len() > l_resp_at {
            return l_resp_at + 1 + buf[l_resp_at] as usize + 6;
        }
    }
    0
}

fn server_plain_prefix(buf: &[u8]) -> usize {
    let mut n = hello_len(buf).unwrap_or(0);
    if buf.len() >= n + 20 && buf[n] == 0x02 && buf[n + 1] == 0x12 && buf[n + 2] == 0x10 {
        n += 20;
    }
    n
}

fn srand_offset(buf: &[u8]) -> Option<usize> {
    let base = hello_len(buf).unwrap_or(0);
    if buf.len() >= base + 20 && buf[base] == 0x02 && buf[base + 1] == 0x12 && buf[base + 2] == 0x10 {
        Some(base)
    } else {
        None
    }
}

fn encrypted_chunks(
    chunks: &[(u32, Vec<u8>, f64)],
    prefix: usize,
) -> Vec<(u32, Vec<u8>, f64)> {
    let mut out = Vec::new();
    let mut left = prefix;
    for (seq, d, ts) in chunks {
        if left >= d.len() {
            left -= d.len();
            continue;
        }
        let s = left;
        left = 0;
        let mut nd = d.clone();
        nd.drain(..s);
        out.push((seq.wrapping_add(s as u32), nd, *ts));
    }
    out
}

fn encrypted_client_chunks(chunks: &[(u32, Vec<u8>)], prefix: usize) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut left = prefix;
    for (seq, d) in chunks {
        if left >= d.len() {
            left -= d.len();
            continue;
        }
        let s = left;
        left = 0;
        let mut nd = d.clone();
        nd.drain(..s);
        out.push((seq.wrapping_add(s as u32), nd));
    }
    out
}"""

replace_exact(old_client, new_client)

open(P, "w", encoding="utf-8").write(src)
print("патч применён")
