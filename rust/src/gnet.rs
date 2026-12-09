use std::collections::BTreeMap;

use crate::crypto::{hmac_md5, Rc4};
use crate::keys::{self, CachedKey};
use crate::mppc;
use crate::net::{ConnKey, TcpSeg};

const HANDSHAKE: &str =
    "рукопожатие не поймано: запустите запись ДО входа в игру (на экране входа/лаунчера)";
const MAX_SKIP: usize = 64 * 1024 * 1024;
// Минимальный осмысленный выход s2c для ключа из кэша (отсечь ложные совпадения).
const MIN_CACHED_S2C: usize = 1024;

pub struct Session {
    pub conn: ConnKey,
    cli: Vec<(u32, Vec<u8>)>,
    srv: BTreeMap<u32, (bool, Vec<u8>, f64)>,
}

#[derive(Clone)]
pub struct Decoded {
    pub c2s: Vec<u8>,
    pub s2c: Vec<u8>,
    pub info: String,
    /// Блоков MPPC и испорченных блоков: чтобы выбрать ключ по качеству,
    /// а не по длине мусора от неподходящего ключа.
    pub blocks: usize,
    pub bad: usize,
    /// Границы расшифрованного потока: (смещение в s2c, метка времени pcap).
    /// Позволяет привязать события внутри s2c к реальному времени, а не только
    /// к номеру байта. Пусто, если время недоступно (live-захват без pcap).
    pub time_map: Vec<(usize, f64)>,
    /// Сколько байт последнего блока MPPC осталось недописанным.
    ///
    /// Обычно это хвост записи, который не успел дописаться: он не потерян,
    /// но и не разобран. В интерфейсе это видно отдельной строкой — иначе
    /// кажется, что файл кончился целиком.
    pub pending: usize,
    /// Признаки настоящего протокола в расшифрованном потоке.
    ///
    /// Нужны, чтобы отличить настоящую расшифровку от мусора: с неверным
    /// ключом поток кое-как читается, и без этой проверки он проходил как
    /// расшифровка с оценкой 89 из 100.
    pub proto: Protocol,
}

impl Session {
    pub fn new(conn: ConnKey) -> Self {
        Self {
            conn,
            cli: Vec::new(),
            srv: BTreeMap::new(),
        }
    }

    pub fn feed(&mut self, seg: TcpSeg) {
        self.feed_at(seg, 0.0);
    }

    /// То же, что `feed`, но с меткой времени кадра: она нужна для привязки
    /// расшифрованных событий к реальному времени записи.
    pub fn feed_at(&mut self, seg: TcpSeg, ts: f64) {
        if seg.payload.is_empty() {
            return;
        }
        if seg.to_server {
            self.cli.push((seg.seq, seg.payload));
        } else {
            self.srv.insert(seg.seq, (seg.psh, seg.payload, ts));
        }
    }

    fn server_chunks(&self) -> Vec<(u32, Vec<u8>, f64)> {
        if self.srv.is_empty() {
            return Vec::new();
        }
        let base = *self.srv.keys().next().unwrap();
        let mut buf = Vec::new();
        let mut pos = base;
        let mut ends: BTreeMap<usize, f64> = BTreeMap::new();
        let mut last_ts = 0.0;
        for (seq, (psh, d, ts)) in &self.srv {
            if (*seq as u64 + d.len() as u64) <= pos as u64 {
                continue;
            }
            if *seq > pos {
                buf.resize(buf.len() + (*seq - pos) as usize, 0);
                pos = *seq;
            }
            let skip = pos.wrapping_sub(*seq) as usize;
            if skip < d.len() {
                buf.extend_from_slice(&d[skip..]);
            }
            pos = seq.wrapping_add(d.len() as u32);
            last_ts = *ts;
            if *psh {
                ends.insert((pos.wrapping_sub(base)) as usize, *ts);
            }
        }
        let mut out = Vec::new();
        let mut prev = 0usize;
        for (e, ts) in ends {
            if e > prev && e <= buf.len() {
                out.push((base.wrapping_add(prev as u32), buf[prev..e].to_vec(), ts));
                prev = e;
            }
        }
        if prev < buf.len() {
            out.push((
                base.wrapping_add(prev as u32),
                buf[prev..].to_vec(),
                last_ts,
            ));
        }
        out
    }

    /// Зашифрованная часть серверного потока — без открытого `hello`.
    ///
    /// Первая посылка сервера (62 байта `01 3c...`) и служебная
    /// `02 12 10 <srand>` не зашифрованы: RC4 начинается только после них.
    /// Если брать весь поток целиком, сдвиг ключевого потока «уедет» на
    /// длину открытой части — и подбор сдвига никогда не сойдётся.
    pub fn encrypted_server_stream(&self) -> Vec<u8> {
        let sv = self.server_chunks();
        let buf: Vec<u8> = sv.iter().flat_map(|(_, d, _)| d.iter().copied()).collect();
        let prefix = server_plain_prefix(&buf);
        let mut out = Vec::new();
        for (_, d, _) in encrypted_chunks(&sv, prefix) {
            out.extend_from_slice(&d);
        }
        out
    }

    /// Зашифрованная часть клиентского потока — без открытого рукопожатия.
    ///
    /// Первая клиентская посылка (рукопожатие `03 41...` либо токен
    /// `0x451`) не зашифрована, RC4 начинается со следующей.
    pub fn encrypted_client_stream(&self) -> Vec<u8> {
        let cli = self.client_chunks();
        let buf: Vec<u8> = cli.iter().flat_map(|(_, p)| p.iter().copied()).collect();
        let prefix = client_plain_prefix(&buf);
        let mut out = Vec::new();
        for (_, d) in encrypted_client_chunks(&cli, prefix) {
            out.extend_from_slice(&d);
        }
        out
    }

    /// Клиентские посылки по порядку seq. Первая посылка (рукопожатие GNET
    /// `03 41...` / `02...`, либо открытый токен `0x451` при подключении к
    /// игровому серверу) НЕ зашифрована — RC4 начинается со следующей.
    ///
    /// Перекрывающиеся сегменты (ретрансмиссии) НЕ дублируются: иначе байты
    /// повтора попали бы в поток второй раз, ключевой поток RC4 сдвинулся бы
    /// на длину повтора, и всё после него читалось бы как мусор. Серверная
    /// сторона собирается так же — см. `server_chunks`.
    ///
    /// Пропущенные сегменты заменяются нулями: так сдвиг ключевого потока
    /// сохраняется (иначе после пропуска расшифровка невозможна вовсе).
    fn client_chunks(&self) -> Vec<(u32, Vec<u8>)> {
        let mut cli = self.cli.clone();
        cli.sort_by_key(|(seq, _)| *seq);
        let mut out: Vec<(u32, Vec<u8>)> = Vec::new();
        // Конец уже принятых данных (в байтах от начала потока).
        let mut pos: Option<u64> = None;
        for (seq, d) in cli {
            let seq64 = seq as u64;
            match pos {
                None => {
                    out.push((seq, d.clone()));
                    pos = Some(seq64 + d.len() as u64);
                }
                Some(p) => {
                    // Сегмент целиком уже есть — это повтор.
                    if seq64 + d.len() as u64 <= p {
                        continue;
                    }
                    if seq64 > p {
                        // Пропуск: нули, чтобы сдвиг ключа не сбился.
                        out.push((p as u32, vec![0u8; (seq64 - p) as usize]));
                    }
                    let skip = p.saturating_sub(seq64) as usize;
                    if skip < d.len() {
                        out.push((seq.wrapping_add(skip as u32), d[skip..].to_vec()));
                    }
                    pos = Some(seq64 + d.len() as u64);
                }
            }
        }
        out
    }

    pub fn decode(&self) -> Result<Decoded, String> {
        // Два прохода выше этого уровня в actions::decode_file:
        // сначала рукопожатия (узнают ключи), потом кэш. Здесь — общий путь.
        self.decode_handshake_only()
            .or_else(|_| self.decode_cached_any())
    }

    /// Только рукопожатие (сохраняет ключи). Не пробует кэш.
    pub fn decode_handshake_only(&self) -> Result<Decoded, String> {
        let sv = self.server_chunks();
        self.decode_handshake(&sv)
    }

    /// Только кэш ключей (в т.ч. переиспользование ключа другого соединения).
    pub fn decode_cached_any(&self) -> Result<Decoded, String> {
        let sv = self.server_chunks();
        self.decode_cached_scan(&sv)
    }

    fn decode_cached_scan(&self, sv: &[(u32, Vec<u8>, f64)]) -> Result<Decoded, String> {
        let cached = keys::load();
        if cached.is_empty() {
            return Err(format!("{}\nкэш ключей keys.txt пуст", HANDSHAKE));
        }
        // Сначала ключи с тем же соединением, затем ключи других соединений
        // (переход с сервера на сервер / новые ключи могут добавляться).
        let mine: Vec<&CachedKey> = cached.iter().filter(|k| k.conn == self.conn).collect();
        let others: Vec<&CachedKey> = cached.iter().filter(|k| k.conn != self.conn).collect();

        let mut best: Option<Decoded> = None;
        let mut errors = Vec::new();
        for key in mine.iter().chain(others.iter()) {
            // Режим A: та же сессия, продолжение записи — выравнивание по TCP seq.
            // Режим B: новое соединение (другой сервер), ключ тот же — поток с нуля.
            for align in [Align::Seq, Align::Fresh] {
                match self.decode_cached(sv, key, align) {
                    Ok(d) => {
                        // Неправильный ключ часто даёт БОЛЬШЕ байт мусора.
                        // Сначала качество MPPC (bad==0), только потом длина.
                        if best.as_ref().map_or(true, |b| quality(&d) < quality(b)) {
                            best = Some(d);
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
        best.ok_or_else(|| {
            format!(
                "{}\nключи из кэша не подошли: {}",
                HANDSHAKE,
                errors.join("; ")
            )
        })
    }

    fn decode_handshake(&self, sv: &[(u32, Vec<u8>, f64)]) -> Result<Decoded, String> {
        let cli = self.client_chunks();
        if cli.len() < 2 || sv.len() < 2 {
            return Err(HANDSHAKE.into());
        }
        // Логин и приветствие могут быть разбиты на несколько TCP-чанков,
        // поэтому работаем со склеенным потоком, а не с первым чанком.
        let cli_buf: Vec<u8> = cli.iter().flat_map(|(_, p)| p.iter().copied()).collect();
        let sv_buf: Vec<u8> = sv.iter().flat_map(|(_, d, _)| d.iter().copied()).collect();
        let first = &cli_buf;
        // Вход бывает разной длины: `03 41` (67 байт) и `03 1c` (30 байт,
        // 1.7.6). Раньше второй байт сравнивался с `0x41`, и запись 1.7.6
        // не расшифровывалась вовсе. `login_len` проверяет структуру, а не
        // конкретную версию клиента.
        let Some(total) = login_len(first) else {
            return Err(HANDSHAKE.into());
        };
        // `03 <len> <l_ident> <ident> <l_resp> <resp> …`
        let login = &first[..total];
        let l_id = login[2] as usize;
        let ident = &login[3..3 + l_id];
        let l1 = login[3 + l_id] as usize;
        let resp = &login[4 + l_id..4 + l_id + l1];
        // srand лежит в служебном сообщении `02 12 10 <srand>`: либо сразу
        // после приветствия `01 3c ...`, либо само по себе (запись началась
        // с середины соединения, приветствия в ней нет).
        let Some(soff) = srand_offset(&sv_buf) else {
            return Err(HANDSHAKE.into());
        };
        let srand = &sv_buf[soff + 3..soff + 19];

        let mut msg = Vec::with_capacity(resp.len() + srand.len());
        msg.extend_from_slice(resp);
        msg.extend_from_slice(srand);
        let key_c = hmac_md5(ident, &msg);
        let mut c2s = Vec::new();
        let mut rc = Rc4::new(&key_c);
        for (_, p) in encrypted_client_chunks(&cli, client_plain_prefix(&cli_buf)) {
            c2s.extend_from_slice(&rc.crypt(&p));
        }
        if c2s.len() < 19 {
            return Err("короткий расшифрованный клиентский поток".into());
        }
        let crand = &c2s[3..19];
        let mut msg = Vec::with_capacity(resp.len() + crand.len());
        msg.extend_from_slice(resp);
        msg.extend_from_slice(crand);
        let key_s = hmac_md5(ident, &msg);
        let mut rc = Rc4::new(&key_s);

        let mut time_map: Vec<(usize, f64)> = Vec::new();
        // Серверный поток — MPPC, и блок MPPC может не поместиться в один
        // TCP-чанк. Поэтому чанки разбираются ПОДРЯД, одним потоком: хвост
        // недописанного блока переезжает в следующий чанк. Если разбирать
        // каждый чанк отдельно, после первого разорванного блока поток
        // сбивается — и молча, без сообщения об ошибке.
        let mut dec = mppc::Stream::new();
        for (_, c, ts) in encrypted_chunks(sv, server_plain_prefix(&sv_buf)) {
            let d = rc.crypt(&c);
            dec.push(&d);
            time_map.push((dec.out.len(), ts));
        }
        let pending = dec.pending();
        let s2c = dec.out;
        let blocks = dec.st.blocks;
        let bad = dec.st.bad;
        // Рукопожатие разобралось — значит, ключи выведены верно. Но если
        // разобранный поток не похож на протокол, ключи всё равно неверные
        // (например, соединение не то). Не сохраняем такой ключ в кэш.
        let proto = verify(&s2c);
        if !proto.is_real() {
            return Err(format!(
                "рукопожатие разобралось, но поток не похож на протокол ({})",
                proto.why_not()
            ));
        }

        let mut extra = format!(
            "источник ключей рукопожатие\nident       {}\n",
            String::from_utf8_lossy(ident)
        );
        // Сохраняем ключи соединения. RC4-client начинается с cli[1], RC4-server со sv[2].
        if sv.len() >= 3 {
            let key = CachedKey {
                conn: self.conn,
                key_c,
                key_s,
                cli_seq: cli[1].0,
                srv_seq: sv[2].0,
                // Отпечаток сервера: к какому серверу шло подключение.
                server: format!(
                    "{}:{}",
                    std::net::Ipv4Addr::from(self.conn.dst),
                    self.conn.dport
                ),
            };
            match keys::save(&key) {
                Ok(_) => extra.push_str("ключи сохранены в keys.txt\n"),
                Err(e) => extra.push_str(format!("ключи не сохранены: {}\n", e).as_str()),
            }
        }
        Ok(self.result(
            c2s, s2c, key_c, key_s, blocks, bad, pending, time_map, &extra,
        ))
    }

    // Запись начата с середины соединения ИЛИ это новое соединение с тем же ключом.
    fn decode_cached(
        &self,
        sv: &[(u32, Vec<u8>, f64)],
        key: &CachedKey,
        align: Align,
    ) -> Result<Decoded, String> {
        let cli = self.client_chunks();
        if sv.is_empty() {
            return Err("нет данных от сервера".into());
        }
        if cli.is_empty() {
            return Err("нет данных от клиента".into());
        }

        // Где начинается зашифрованный поток сервера:
        // sv[0] = открытый hello(62); дальше возможна открытая `02 12 10 srand`;
        // зашифрованное — после. conn-style login: sv[2]; игровой сервер: sv[1].
        // Открытая часть считается в БАЙТАХ, а не чанками: приветствие и
        // `02 12 10` могут лежать в одном TCP-чанке с зашифрованными данными.
        let sv_buf: Vec<u8> = sv.iter().flat_map(|(_, d, _)| d.iter().copied()).collect();
        let srv_enc = encrypted_chunks(sv, server_plain_prefix(&sv_buf));
        let Some((srv_base, _, _)) = srv_enc.first() else {
            return Err("нет зашифрованных данных от сервера".into());
        };

        // Клиентский зашифрованный поток начинается после открытой первой посылки.
        // Клиентский зашифрованный поток начинается после открытой посылки:
        // логина `03 41...` или токена `0x451`.
        let cli_buf: Vec<u8> = cli.iter().flat_map(|(_, p)| p.iter().copied()).collect();
        let cli_enc = encrypted_client_chunks(&cli, client_plain_prefix(&cli_buf));
        let Some((cli_base, _)) = cli_enc.first() else {
            return Err("нет зашифрованных данных от клиента".into());
        };

        let (skip_s, skip_c) = match align {
            Align::Seq => {
                let skip_s = srv_base.wrapping_sub(key.srv_seq) as usize;
                let skip_c = cli_base.wrapping_sub(key.cli_seq) as usize;
                if skip_s > MAX_SKIP || skip_c > MAX_SKIP {
                    return Err("ключ от другого сеанса".into());
                }
                (skip_s, skip_c)
            }
            Align::Fresh => (0, 0),
        };

        let mut rc = Rc4::new(&key.key_s);
        rc.skip(skip_s);
        let mut time_map: Vec<(usize, f64)> = Vec::new();
        // Ключ из кэша: запись могла начаться с середины соединения, и словарь
        // MPPC тогда пуст — первые ссылки не находят адресата. Поэтому разбор
        // идёт с восстановлением: сбойный блок пропускается, поток
        // продолжается. Сбой ПОСЛЕ первых удачных блоков — уже признак
        // неверного ключа, и такой ключ отбраковывается.
        //
        // Чанки разбираются ПОДРЯД, одним потоком MPPC: блок может не
        // поместиться в один TCP-чанк, и его хвост переезжает дальше.
        let mut dec = mppc::Stream::new();
        for (_, c, ts) in &srv_enc {
            let d = rc.crypt(c);
            dec.push(&d);
            time_map.push((dec.out.len(), *ts));
        }
        let pending = dec.pending();
        let s2c = dec.out;
        let blocks = dec.st.blocks;
        let bad = dec.st.bad;
        let bad_after_good = dec.st.bad_after_good;
        if s2c.len() < MIN_CACHED_S2C {
            return Err("ключ из кэша не подошёл".into());
        }
        // Испорченные блоки в начале — норма для потока с середины соединения;
        // сбой после удачных блоков означает неверный ключ или выравнивание.
        if blocks == 0 || bad_after_good > blocks / 100 + 1 {
            return Err("ключ из кэша не подошёл (MPPC bad)".into());
        }
        // Строгая проверка протокола: с неверным ключом MPPC кое-как читается,
        // и «пакеты GNET» получаются сотни — но ни один их не похож на
        // настоящий сессионный пакет. Без этой проверки неверный ключ
        // проходил как расшифровка (оценка 89 из 100 при полном мусоре).
        let proto = verify(&s2c);
        if !proto.is_real() {
            return Err(format!("ключ из кэша не подошёл ({})", proto.why_not()));
        }
        let bad = bad.max(bad_after_good);
        let mut rc = Rc4::new(&key.key_c);
        rc.skip(skip_c);
        let mut c2s = Vec::new();
        for (_, p) in &cli_enc {
            c2s.extend_from_slice(&rc.crypt(p));
        }
        let mode = match align {
            Align::Seq => "та же сессия",
            Align::Fresh => "новое соединение",
        };
        let extra = format!(
            "источник ключей кэш keys.txt (без рукопожатия, {})\nпропущено байт: сервер {}, клиент {}\n",
            mode, skip_s, skip_c
        );
        Ok(self.result(
            c2s, s2c, key.key_c, key.key_s, blocks, bad, pending, time_map, &extra,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn result(
        &self,
        c2s: Vec<u8>,
        s2c: Vec<u8>,
        key_c: [u8; 16],
        key_s: [u8; 16],
        blocks: usize,
        bad: usize,
        pending: usize,
        time_map: Vec<(usize, f64)>,
        extra: &str,
    ) -> Decoded {
        let proto = verify(&s2c);
        let mut info = String::new();
        info.push_str(extra);
        info.push_str(&format!("key client  {}\n", hex(&key_c)));
        info.push_str(&format!("key server  {}\n", hex(&key_s)));
        info.push_str(&format!("client segs {}\n", self.cli.len()));
        info.push_str(&format!("server blks {} bad {}\n", blocks, bad));
        info.push_str(&format!("c2s bytes   {}\n", c2s.len()));
        info.push_str(&format!("s2c bytes   {}\n", s2c.len()));
        if pending > 0 {
            info.push_str(&format!("хвост блока {}\n", pending));
        }
        info.push_str(&format!(
            "проверка протокола цепочка {} пакетов, сессионных {}{}\n",
            proto.chain,
            proto.magic,
            if proto.is_real() {
                ""
            } else {
                " — НЕ НАСТОЯЩИЙ ПРОТОКОЛ"
            }
        ));
        info.push_str(&format!(
            "разобрано пакетов {}, покрытие потока {:.1}%\n",
            proto.packets,
            proto.coverage()
        ));
        info.push_str("\nGNET packet types (s2c):\n");
        let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
        for (t, _) in packets(&s2c) {
            *counts.entry(t).or_insert(0) += 1;
        }
        let mut top: Vec<_> = counts.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1));
        for (t, n) in top.into_iter().take(40) {
            info.push_str(&format!("  {:>5}  {}\n", t, n));
        }
        Decoded {
            c2s,
            s2c,
            info,
            blocks,
            bad,
            pending,
            time_map,
            proto,
        }
    }
}

/// Чем меньше кортеж, тем лучше расшифровка.
///
/// Первый критерий — настоящий ли это протокол: поток, расшифрованный
/// неверным ключом, даёт длинные «цепочки» случайных байт, и без этого
/// признака он выигрывал у настоящей расшифровки по длине.
fn quality(d: &Decoded) -> (usize, usize, usize, usize) {
    let ratio = if d.blocks > 0 {
        d.bad.saturating_mul(1000) / d.blocks
    } else {
        1000
    };
    let not_real = if d.proto.is_real() { 0 } else { 1 };
    (not_real, ratio, d.bad, usize::MAX - d.s2c.len())
}

#[derive(Clone, Copy)]
enum Align {
    Seq,
    Fresh,
}

/// Индекс первого зашифрованного серверного чанка.
///
/// Второй байт приветствия — длина пакета минус два. У разных версий клиента
/// она разная: в эталонной записи `01 3c` (62 байта), у 1.7.6 — `01 3a`
/// (60 байт). Раньше здесь был жёстко зашит `3c`, и запись 1.7.6 не
/// расшифровывалась вовсе. Поля `00 01 ... 00` и ASCII-соль проверяются по
/// смыслу, а не по конкретным байтам версии.
fn hello_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 26 || buf[0] != 0x01 || buf[2] != 0x10 {
        return None;
    }
    let total = buf[1] as usize + 2;
    if total < 26 || total > buf.len() {
        return None;
    }
    // Заголовок: `01 <len> 10 | <4 id> | <4 нуля> | <8 random> | 00 01 ... 00`.
    if buf[19] != 0x00 || buf[20] != 0x01 || buf[23] != 0x00 {
        return None;
    }
    // Дальше ASCII-строка (соль сервера). В эталонной записи она
    // заканчивается двумя нулями, у 1.7.6 — одним; принимаем оба варианта.
    let mut end = 24;
    while end < total && buf[end] >= 0x20 && buf[end] < 0x7f {
        end += 1;
    }
    if end < 32 {
        return None;
    }
    let terminated = (end + 1 == total && buf[end] == 0x00)
        || (end + 2 == total && buf[end] == 0x00 && buf[end + 1] == 0x00);
    if !terminated {
        return None;
    }
    Some(total)
}

/// Длина открытого пакета входа `03 <len> <ident> <resp> ...`.
///
/// Второй байт — длина пакета минус два. У эталонной записи это `03 41`
/// (67 байт), у 1.7.6 — `03 1c` (30 байт): раньше проверка требовала именно
/// `0x41`, из-за чего вход 1.7.6 не распознавался и ключ не выводился.
/// Здесь проверяется структура, а не конкретная версия:
///   `03 <len> <l_ident> <ident> <l_resp> <resp> [<служебный хвост>]`.
fn login_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 8 || buf[0] != 0x03 {
        return None;
    }
    let total = buf[1] as usize + 2;
    if total < 8 || total > buf.len() {
        return None;
    }
    let l_id = buf[2] as usize;
    if l_id == 0 || l_id > 64 || 3 + l_id >= total {
        return None;
    }
    // Имя учётной записи — печатный ASCII.
    let ident = &buf[3..3 + l_id];
    if !ident.iter().all(|b| (0x20..0x7f).contains(b)) {
        return None;
    }
    let lrp = 3 + l_id;
    let l_resp = buf[lrp] as usize;
    if l_resp == 0 || 4 + l_id + l_resp > total {
        return None;
    }
    // Хвост после `resp` — служебный пакет `?? 04 ff ff ff ff`. Он есть и в
    // эталонной записи (`02 04 …`), и в 1.7.6 (`00 04 …`); первый байт
    // различается, остальное совпадает.
    if total >= 6 {
        let t = total - 6;
        if buf[t] != 0x00 && buf[t] != 0x02 {
            return None;
        }
        if buf[t + 1..total] != [0x04, 0xff, 0xff, 0xff, 0xff] {
            return None;
        }
    }
    Some(total)
}

/// Вид ОТКРЫТОЙ клиентской посылки, по которой видно, что соединение есть.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientOpen {
    /// Пакет входа `03 <len> <ident> <resp>` — из него берётся ключ сессии.
    Login,
    /// Открытый заголовок токена `84 51 <len> …` — вход на игровой сервер.
    Token,
}

/// Что за открытая посылка пришла от клиента (по первому байту payload).
///
/// Нужно живому логу: без этого в записи видно только счётчики, и человек не
/// понимает, поймал он вход на игровой сервер (`0x451`) или нет.
pub fn client_open_kind(payload: &[u8]) -> Option<ClientOpen> {
    if payload.len() >= 3 && payload[0] == 0x84 && payload[1] == 0x51 {
        return Some(ClientOpen::Token);
    }
    // Первая посылка соединения. Полный разбор требует всего пакета, но в
    // живом логе достаточно начала: `03` — это вход, а не шифротекст.
    if payload.len() >= 3 && payload[0] == 0x03 {
        return Some(ClientOpen::Login);
    }
    None
}

/// Индекс первого зашифрованного клиентского чанка.
///
/// Если первая посылка открытая — её не считаем: рукопожатие `03 …` / `02…`
/// (login) либо токен `0x451` (игровой сервер). Если запись начата посреди
/// соединения, первый чанк уже зашифрован → 0.
fn client_plain_prefix(buf: &[u8]) -> usize {
    if buf.len() >= 3 && buf[0] == 0x84 && buf[1] == 0x51 {
        return 3 + buf[2] as usize;
    }
    if let Some(total) = login_len(buf) {
        return total;
    }
    // Обрезанное рукопожатие (нет служебного хвоста): открытая часть
    // заканчивается сразу после `resp`.
    if buf.len() >= 4 && buf[0] == 0x03 {
        let l_id = buf[2] as usize;
        let lrp = 3 + l_id;
        if l_id > 0 && lrp < buf.len() {
            let l_resp = buf[lrp] as usize;
            let end = lrp + 1 + l_resp;
            if end <= buf.len() {
                return end;
            }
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
    if buf.len() >= base + 20 && buf[base] == 0x02 && buf[base + 1] == 0x12 && buf[base + 2] == 0x10
    {
        Some(base)
    } else {
        None
    }
}

fn encrypted_chunks(chunks: &[(u32, Vec<u8>, f64)], prefix: usize) -> Vec<(u32, Vec<u8>, f64)> {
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
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn cuint(buf: &[u8], p: usize) -> Option<(u32, usize)> {
    let b = *buf.get(p)?;
    if b < 0x80 {
        Some((b as u32, p + 1))
    } else if b < 0xC0 {
        let hi = ((b & 0x3f) as u32) << 8;
        Some((hi | (*buf.get(p + 1)? as u32), p + 2))
    } else if b < 0xE0 {
        Some((
            u32::from_be_bytes([
                b & 0x1f,
                *buf.get(p + 1)?,
                *buf.get(p + 2)?,
                *buf.get(p + 3)?,
            ]),
            p + 4,
        ))
    } else {
        Some((
            u32::from_be_bytes([
                *buf.get(p + 1)?,
                *buf.get(p + 2)?,
                *buf.get(p + 3)?,
                *buf.get(p + 4)?,
            ]),
            p + 5,
        ))
    }
}

/// Магия тела «сессионного» пакета GNET.
///
/// Настоящий клиент и сервер начинают тело таких пакетов с этих четырёх
/// байт. В потоке, расшифрованном НЕВЕРНЫМ ключом, такая последовательность
/// не встречается ни разу (вероятность случайного попадания — 2^-32 на
/// позицию), поэтому это главный признак «а это вообще данные или мусор».
///
/// У 1.7.6 эта константа другая: `00 00 04 00`. Проверяются обе.
pub const SESSION_MAGIC: [u8; 4] = [0x09, 0x2c, 0x79, 0x81];
pub const SESSION_MAGIC_17: [u8; 4] = [0x00, 0x00, 0x04, 0x00];

pub fn is_session_magic(body: &[u8]) -> bool {
    body.len() >= 4 && (body[..4] == SESSION_MAGIC || body[..4] == SESSION_MAGIC_17)
}

/// Сколько пакетов подряд должно идти, чтобы цепочку можно было считать настоящей.
///
/// Контрольная величина: у настоящего потока цепочка — сотни и тысячи
/// пакетов, у мусора из неверного ключа — единицы.
pub const MIN_CHAIN: usize = 16;

/// Признаки того, что поток — настоящая расшифровка протокола GNET.
#[derive(Clone, Copy, Debug, Default)]
pub struct Protocol {
    /// Всего разобрано пакетов (с ресинхронизацией).
    pub packets: usize,
    /// Самая длинная непрерывная цепочка корректных пакетов.
    pub chain: usize,
    /// Пакетов, тело которых начинается с магии сессии.
    pub magic: usize,
    /// Сколько байт покрыто пакетами.
    pub covered: usize,
    /// Всего байт в потоке.
    pub total: usize,
}

impl Protocol {
    /// Доля разобранных байт, проценты.
    pub fn coverage(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        self.covered as f64 * 100.0 / self.total as f64
    }

    /// Настоящий ли это расшифрованный поток.
    ///
    /// Проверка намеренно строгая. Одного «прочиталось как GNET» мало:
    /// с неверным ключом случайные байты тоже выстраиваются в длинные цепочки
    /// «пакетов». Нужны два признака сразу:
    ///
    ///   * «сессионный» пакет GNET (тело начинается с магии `09 2c 79 81`) —
    ///     в мусоре он не встречается ни разу;
    ///   * длинная непрерывная цепочка корректных пакетов.
    ///
    /// Только при выполнении обоих условий поток считается настоящим.
    pub fn is_real(&self) -> bool {
        self.magic > 0 && self.chain >= MIN_CHAIN
    }

    /// Короткое объяснение, почему поток не признан настоящим.
    pub fn why_not(&self) -> String {
        if self.magic == 0 {
            return "нет ни одного сессионного пакета GNET (магия 09 2c 79 81)".into();
        }
        format!(
            "цепочка пакетов слишком короткая: {} (нужно {})",
            self.chain, MIN_CHAIN
        )
    }
}

/// Проверить поток на признаки настоящей расшифровки протокола.
pub fn verify(buf: &[u8]) -> Protocol {
    let scan = scan(buf);
    let mut chain = 0usize;
    let mut cur = 0usize;
    let mut prev_end: Option<usize> = None;
    for p in &scan.packets {
        match prev_end {
            Some(end) if end == p.offset => cur += 1,
            _ => cur = 1,
        }
        if cur > chain {
            chain = cur;
        }
        prev_end = Some(p.body + p.len);
    }
    let magic = scan
        .packets
        .iter()
        .filter(|p| buf.len() >= p.body + 4 && is_session_magic(&buf[p.body..]))
        .count();
    Protocol {
        packets: scan.packets.len(),
        chain,
        magic,
        covered: scan.covered,
        total: buf.len(),
    }
}

/// Один разобранный пакет GNET.
#[derive(Clone, Copy, Debug)]
pub struct Packet {
    /// Смещение заголовка пакета в потоке.
    pub offset: usize,
    /// Тип пакета.
    pub kind: u32,
    /// Смещение тела (сразу после заголовка).
    pub body: usize,
    /// Длина тела.
    pub len: usize,
}

/// Потерянный участок: парсер не смог продолжить и пересканировал вперёд.
#[derive(Clone, Copy, Debug)]
pub struct Gap {
    pub offset: usize,
    pub len: usize,
}

/// Результат разбора потока: пакеты, потери и покрытие.
///
/// `covered` — сколько байт заняли разобранные пакеты; `total` — размер потока.
/// Если `covered` заметно меньше `total`, разбор неполный и это видно в отчёте.
#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub packets: Vec<Packet>,
    pub gaps: Vec<Gap>,
    pub covered: usize,
    pub total: usize,
}

impl Scan {
    /// Доля разобранных байт в процентах.
    pub fn coverage(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        self.covered as f64 * 100.0 / self.total as f64
    }

    pub fn lost(&self) -> usize {
        self.gaps.iter().map(|g| g.len).sum()
    }
}

/// Типы выше этого значения считаются мусором при поиске синхронизации.
/// Наблюдаемые реальные типы — до 30513; запас берём с большим округлением.
const MAX_TYPE: u32 = 0x000F_FFFF;
/// Сколько байт вперёд ищем следующий корректный пакет.
const RESYNC_WINDOW: usize = 64 * 1024;

/// Разобрать заголовок пакета по смещению `p`.
/// Возвращает (тип, смещение тела, конец пакета).
fn parse_at(buf: &[u8], p: usize) -> Option<(u32, usize, usize)> {
    let (t, q) = cuint(buf, p)?;
    if t > MAX_TYPE {
        return None;
    }
    let (s, q) = cuint(buf, q)?;
    let end = q.checked_add(s as usize)?;
    if end > buf.len() {
        return None;
    }
    Some((t, q, end))
}

/// Разобрать один пакет по смещению. Нужен для точной привязки маркеров:
/// если маркер сам начинается с заголовка, это видно без внешнего сканера.
pub fn packet_at(buf: &[u8], p: usize) -> Option<Packet> {
    let (kind, body, end) = parse_at(buf, p)?;
    Some(Packet {
        offset: p,
        kind,
        body,
        len: end - body,
    })
}

/// Разобрать только заголовок пакета: (тип, смещение тела, длина тела).
///
/// В отличие от `packet_at` тело не обязано целиком лежать в буфере: этого
/// достаточно, чтобы пройти по цепочке пакетов, расшифровывая поток
/// на ходу, а не целиком.
pub fn header_at(buf: &[u8], p: usize) -> Option<(u32, usize, usize)> {
    let (t, q) = cuint(buf, p)?;
    if t > MAX_TYPE {
        return None;
    }
    let (s, q) = cuint(buf, q)?;
    Some((t, q, s as usize))
}

/// Проверить, что по смещению `p` подряд идут `n` корректных пакетов.
/// Конец буфера считается корректным завершением, чтобы не терять последний пакет.
fn chain_ok(buf: &[u8], p: usize, n: usize) -> bool {
    let mut cur = p;
    for _ in 0..n {
        match parse_at(buf, cur) {
            Some((_, _, end)) => {
                if end == buf.len() {
                    return true;
                }
                cur = end;
            }
            None => return false,
        }
    }
    true
}

/// Сколько корректных пакетов идёт подряд от самого начала буфера.
///
/// Ноль означает, что поток начинается не с границы пакета (запись могла
/// начаться с середины) — тогда границу надо искать отдельно.
/// Главный признак настоящего GNET-потока: цепочка длинная. У мусора она
/// обрывается сразу, у настоящего потока в реальной записи — 146 пакетов.
pub fn chain_len(buf: &[u8]) -> usize {
    let mut p = 0usize;
    let mut n = 0usize;
    while let Some(pk) = packet_at(buf, p) {
        let end = pk.body + pk.len;
        if end > buf.len() {
            break;
        }
        p = end;
        n += 1;
    }
    n
}

/// Разобрать поток с восстановлением синхронизации.
///
/// Раньше парсер просто останавливался на первом же сбое и терял весь остаток
/// потока (в реальной записи — до 98% s2c). Теперь при сбое ищем ближайшее
/// место, где снова идут подряд корректные пакеты, а потерянный участок
/// записываем в `gaps` и учитываем в покрытии.
pub fn scan(buf: &[u8]) -> Scan {
    let mut out = Scan {
        total: buf.len(),
        ..Default::default()
    };
    let mut p = 0usize;
    // После потери синхронизации одиночный пакет доверяем без проверки соседа:
    // иначе первый корректный пакет перед мусором тоже считался бы потерей.
    let mut after_gap = true;
    while p < buf.len() {
        if let Some((t, body, end)) = parse_at(buf, p) {
            if end == buf.len() || after_gap || chain_ok(buf, end, 1) {
                out.packets.push(Packet {
                    offset: p,
                    kind: t,
                    body,
                    len: end - body,
                });
                out.covered += end - p;
                p = end;
                after_gap = false;
                continue;
            }
        }
        // Сбой: ищем ближайшую точку, где снова минимум два пакета подряд.
        let limit = (p + RESYNC_WINDOW).min(buf.len());
        let mut q = p + 1;
        let mut found = None;
        while q < limit {
            if chain_ok(buf, q, 2) {
                found = Some(q);
                break;
            }
            q += 1;
        }
        let end = found.unwrap_or(limit).max(p + 1);
        out.gaps.push(Gap {
            offset: p,
            len: end - p,
        });
        p = end;
        after_gap = true;
    }
    out
}

/// Совместимая обёртка: только пакеты, без потерь.
pub fn packets(buf: &[u8]) -> Vec<(u32, &[u8])> {
    scan(buf)
        .packets
        .into_iter()
        .map(|p| (p.kind, &buf[p.body..p.body + p.len]))
        .collect()
}

/// Пакет, в котором лежит указанное смещение.
///
/// Нужен, чтобы значение из таблицы можно было привязать к пакету трафика:
/// само смещение говорит, ГДЕ в потоке написано значение, а пакет — что это
/// за сообщение. Пакеты в `Scan` идут по возрастанию смещения, поэтому
/// ищем бинарным поиском по границе пакета.
pub fn packet_containing(scan: &Scan, offset: usize) -> Option<Packet> {
    let packets = &scan.packets;
    // Ищем первый пакет, чей конец строго больше смещения.
    let mut lo = 0usize;
    let mut hi = packets.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        let end = packets[mid].body + packets[mid].len;
        if end > offset {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    let p = packets.get(lo)?;
    if offset >= p.offset && offset < p.body + p.len {
        Some(*p)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cu(v: u32) -> Vec<u8> {
        if v < 0x80 {
            vec![v as u8]
        } else if v < 0x4000 {
            vec![0x80 | (v >> 8) as u8, v as u8]
        } else if v < 0x2000_0000 {
            vec![
                0xC0 | (v >> 24) as u8,
                (v >> 16) as u8,
                (v >> 8) as u8,
                v as u8,
            ]
        } else {
            vec![
                0xE0,
                (v >> 24) as u8,
                (v >> 16) as u8,
                (v >> 8) as u8,
                v as u8,
            ]
        }
    }

    fn packet(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut v = cu(kind);
        v.extend(cu(body.len() as u32));
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn scan_reads_clean_stream_with_full_coverage() {
        let mut buf = Vec::new();
        buf.extend(packet(100, &[1, 2, 3]));
        buf.extend(packet(200, &[]));
        buf.extend(packet(0x451, &[9; 10]));
        let s = scan(&buf);
        assert_eq!(s.packets.len(), 3);
        assert_eq!(s.gaps.len(), 0);
        assert_eq!(s.covered, buf.len());
        assert!((s.coverage() - 100.0).abs() < 1e-9);
        assert_eq!(packets(&buf).len(), 3);
    }

    #[test]
    fn scan_resyncs_after_garbage_and_reports_gap() {
        let mut buf = Vec::new();
        buf.extend(packet(100, &[1, 2, 3]));
        let first_len = buf.len();
        // Мусор, который раньше останавливал парсер навсегда.
        buf.extend([0xFF; 7]);
        let second = packet(200, &[7; 4]);
        let third = packet(201, &[8; 4]);
        buf.extend(&second);
        buf.extend(&third);
        let s = scan(&buf);
        assert_eq!(s.packets.len(), 3);
        assert_eq!(s.packets[0].kind, 100);
        assert_eq!(s.packets[1].kind, 200);
        assert_eq!(s.packets[2].kind, 201);
        assert_eq!(s.gaps.len(), 1);
        assert_eq!(s.gaps[0].offset, first_len);
        assert_eq!(s.gaps[0].len, 7);
        assert_eq!(s.covered, buf.len() - 7);
        assert!(s.coverage() < 100.0);
    }

    #[test]
    fn scan_rejects_absurd_type() {
        // 0x09020002 раньше принимался за тип и ломал весь дальнейший разбор.
        let mut buf = vec![0xC9, 0xFF, 0xFF, 0xFF, 0xFF];
        buf.extend(packet(300, &[1]));
        buf.extend(packet(301, &[2]));
        let s = scan(&buf);
        assert_eq!(s.packets.len(), 2);
        assert_eq!(s.gaps[0].offset, 0);
        assert_eq!(s.gaps[0].len, 5);
        assert!(s.packets.iter().all(|p| p.kind < MAX_TYPE));
    }

    #[test]
    fn scan_handles_empty_and_truncated() {
        assert_eq!(scan(&[]).packets.len(), 0);
        let mut buf = cu(100);
        buf.extend(cu(50));
        buf.extend([1, 2, 3]); // тело обещано длиннее, чем есть
        let s = scan(&buf);
        assert_eq!(s.packets.len(), 0);
        assert_eq!(s.gaps.len(), 1);
    }

    #[test]
    fn packet_containing_finds_the_right_message() {
        let mut buf = Vec::new();
        buf.extend(packet(100, &[1, 2, 3]));
        buf.extend(packet(200, &[4; 10]));
        let s = scan(&buf);
        // Смещение внутри тела второго пакета.
        let second_body = s.packets[1].body;
        let p = packet_containing(&s, second_body + 3).expect("пакет");
        assert_eq!(p.kind, 200);
        // Смещение в теле первого пакета.
        let p = packet_containing(&s, s.packets[0].body).expect("пакет");
        assert_eq!(p.kind, 100);
        // Между пакетами и после конца — пакета нет.
        assert!(packet_containing(&s, buf.len() + 10).is_none());
        assert!(packet_containing(&scan(&[]), 0).is_none());
    }

    #[test]
    fn packet_containing_finds_every_byte_of_a_packet() {
        let mut buf = Vec::new();
        buf.extend(packet(300, &[7; 32]));
        let s = scan(&buf);
        let p = s.packets[0];
        for off in p.offset..p.body + p.len {
            let found = packet_containing(&s, off).expect("пакет");
            assert_eq!(found.kind, 300);
            assert_eq!(found.offset, p.offset);
        }
    }

    /// Настоящий поток: сессионные пакеты с магией и длинная цепочка.
    fn real_like_stream() -> Vec<u8> {
        let mut buf = Vec::new();
        for i in 0..40u32 {
            let mut body = SESSION_MAGIC.to_vec();
            body.extend_from_slice(&i.to_le_bytes());
            body.extend_from_slice(&[0xAB; 24]);
            buf.extend(packet(0x52, &body));
        }
        buf
    }

    #[test]
    fn verify_accepts_real_protocol_stream() {
        let buf = real_like_stream();
        let p = verify(&buf);
        assert_eq!(p.magic, 40, "все пакеты сессионные");
        assert_eq!(p.chain, 40);
        assert!(p.is_real(), "настоящий поток должен проходить проверку");
    }

    #[test]
    fn verify_accepts_176_session_magic() {
        // 1.7.6: тело сессионного пакета начинается с `00 00 04 00`.
        let mut buf = Vec::new();
        for i in 0..40u32 {
            let mut body = SESSION_MAGIC_17.to_vec();
            body.extend_from_slice(&i.to_be_bytes());
            body.extend_from_slice(&[0xAB; 24]);
            buf.extend(packet(0x52, &body));
        }
        let p = verify(&buf);
        assert_eq!(p.magic, 40);
        assert_eq!(p.chain, 40);
        assert!(p.is_real(), "поток 1.7.6 должен проходить проверку");
    }

    #[test]
    fn verify_rejects_random_bytes() {
        // Детерминированный шум: длинная цепочка «пакетов» может случайно
        // получиться, но сессионного пакета не будет ни одного.
        let mut buf = Vec::new();
        let mut x: u32 = 987654321;
        for _ in 0..20000 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            buf.push((x >> 16) as u8);
        }
        let p = verify(&buf);
        assert_eq!(p.magic, 0, "в шуме не бывает сессионных пакетов");
        assert!(!p.is_real(), "шум не должен проходить проверку");
        assert!(
            p.why_not().contains("сессионн"),
            "объяснение: {}",
            p.why_not()
        );
    }

    #[test]
    fn verify_rejects_stream_without_session_packets() {
        // Пакеты идут, цепочка длинная — но тела «чужие».
        let mut buf = Vec::new();
        for _ in 0..40 {
            buf.extend(packet(0x52, &[0x11; 28]));
        }
        let p = verify(&buf);
        assert_eq!(p.magic, 0);
        assert!(!p.is_real());
    }

    // ---------------------------------------------------------------- открытая часть

    /// Приветствие сервера из реальной записи (62 байта).
    fn hello() -> Vec<u8> {
        let mut v = vec![0x01, 0x3c, 0x10];
        v.extend_from_slice(&[0x2d, 0x00, 0x00, 0xc0]);
        v.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        v.extend_from_slice(&[0x87, 0xba, 0xfc, 0x76, 0x2c, 0xae, 0x72, 0xa7]);
        v.extend_from_slice(&[0x00, 0x01, 0x08, 0x08, 0x00]);
        v.extend_from_slice(b"#30000263f56a71582569bb6cfe69bb6d0ez");
        v.extend_from_slice(&[0x00, 0x00]);
        v
    }

    #[test]
    fn hello_is_62_bytes() {
        let h = hello();
        assert_eq!(h.len(), 62);
        assert_eq!(hello_len(&h), Some(62));
        // Обрезанное приветствие не опознаётся.
        assert_eq!(hello_len(&h[..40]), None);
    }

    #[test]
    fn hello_176_is_60_bytes_and_recognized() {
        // Реальное приветствие 1.7.6: второй байт `3a` (60 байт) вместо `3c`.
        let h = hex_bytes(
            "013a10000000d000000000e07db0bd5255a33b0001070600223330303030313832\
             626636333038333335333633303833376530363330383337366200",
        );
        assert_eq!(h.len(), 60);
        assert_eq!(hello_len(&h), Some(60));
        // И следом `02 12 10 <srand>` — открытая часть 80 байт.
        let mut buf = h;
        buf.extend_from_slice(&[0x02, 0x12, 0x10]);
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(0x01);
        assert_eq!(server_plain_prefix(&buf), 80);
        assert_eq!(srand_offset(&buf), Some(60));
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn login_176_is_30_bytes_and_recognized() {
        // `03 1c 04 "test" 10 <resp16> 00 04 ff ff ff ff`.
        let login = hex_bytes(
            "031c047465737410476eda0f2d0513fb245ed93bd55349070004ffffffff",
        );
        assert_eq!(login.len(), 30);
        assert_eq!(login_len(&login), Some(30));
        assert_eq!(client_plain_prefix(&login), 30);
        assert_eq!(client_open_kind(&login), Some(ClientOpen::Login));
    }

    #[test]
    fn server_prefix_counts_hello_and_srand() {
        // Только приветствие — зашифрованная часть с него.
        let mut buf = hello();
        buf.extend_from_slice(&[0xAA; 10]);
        assert_eq!(server_plain_prefix(&buf), 62);

        // Приветствие + служебное `02 12 10 <srand16> <x>`.
        let mut buf = hello();
        buf.extend_from_slice(&[0x02, 0x12, 0x10]);
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(0x25);
        buf.extend_from_slice(&[0xAA; 10]);
        assert_eq!(server_plain_prefix(&buf), 82);
        assert_eq!(srand_offset(&buf), Some(62));

        // Запись началась с середины соединения: приветствия нет.
        let mut buf = vec![0x02, 0x12, 0x10];
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(0x25);
        buf.extend_from_slice(&[0xAA; 10]);
        assert_eq!(server_plain_prefix(&buf), 20);
        assert_eq!(srand_offset(&buf), Some(0));
    }

    #[test]
    fn client_prefix_understands_token_and_login() {
        // Токен `0x451`: `84 51 <len> <len байт>`.
        let mut buf = vec![0x84, 0x51, 0x2e];
        buf.extend_from_slice(&[0x00; 46]);
        buf.extend_from_slice(&[0xAA; 10]);
        assert_eq!(client_plain_prefix(&buf), 49);

        // Классический логин: 67 байт.
        let mut buf = vec![0x03, 0x41, 0x09];
        buf.extend_from_slice(b"000000001");
        buf.push(0x30);
        buf.extend_from_slice(b"0123456789abcdef0123456789abcdef0123456789abcdef");
        buf.extend_from_slice(&[0x02, 0x04, 0xff, 0xff, 0xff, 0xff]);
        buf.extend_from_slice(&[0xAA; 10]);
        assert_eq!(client_plain_prefix(&buf), 67);

        // Начало с середины соединения — открытой части нет.
        assert_eq!(client_plain_prefix(&[0xaf, 0xdc, 0xe3, 0x7b]), 0);

        // Без служебного хвоста `02 04 ff ff ff ff` открытая часть обрывается
        // сразу после `resp`.
        let mut buf = vec![0x03, 0x41, 0x09];
        buf.extend_from_slice(b"000000001");
        buf.push(0x30);
        buf.extend_from_slice(b"0123456789abcdef0123456789abcdef0123456789abcdef");
        assert_eq!(client_plain_prefix(&buf), 61);
        buf.extend_from_slice(&[0x02, 0x04, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(client_plain_prefix(&buf), 67);
        // Неправильный хвост хвостом не считается.
        buf[61] = 0x03;
        assert_eq!(client_plain_prefix(&buf), 61);
    }

    #[test]
    fn encrypted_chunks_cut_the_plain_part_bytewise() {
        // Открытая часть заканчивается ПОСЕРЕДИНЕ чанка — так бывает, когда
        // заголовок и зашифрованные данные попали в один TCP-сегмент.
        let chunks: Vec<(u32, Vec<u8>, f64)> = vec![
            (100, vec![0x01, 0x02, 0x03, 0x04, 0x05], 1.0),
            (105, vec![0x06, 0x07], 2.0),
        ];
        let enc = encrypted_chunks(&chunks, 3);
        assert_eq!(enc.len(), 2);
        assert_eq!(enc[0].0, 103);
        assert_eq!(enc[0].1, vec![0x04, 0x05]);
        assert_eq!(enc[1].0, 105);
        assert_eq!(enc[1].1, vec![0x06, 0x07]);

        let cli: Vec<(u32, Vec<u8>)> = vec![(10, vec![0xAA; 49]), (59, vec![0xBB, 0xCC])];
        let enc = encrypted_client_chunks(&cli, 49);
        assert_eq!(enc.len(), 1);
        assert_eq!(enc[0].0, 59);
        assert_eq!(enc[0].1, vec![0xBB, 0xCC]);
    }

    #[test]
    fn session_skips_open_token_header() {
        // Режим `0x451`: 49 байт открытого заголовка, дальше зашифрованное.
        let conn = ConnKey {
            src: 0x0a000001,
            sport: 1234,
            dst: 0x5cf40064,
            dport: 29000,
        };
        let mut s = Session::new(conn);
        let mut hdr = vec![0x84, 0x51, 0x2e];
        hdr.extend_from_slice(&[0x00; 46]);
        s.feed(TcpSeg {
            conn,
            to_server: true,
            seq: 1,
            psh: true,
            syn: false,
            payload: hdr,
        });
        s.feed(TcpSeg {
            conn,
            to_server: true,
            seq: 50,
            psh: true,
            syn: false,
            payload: vec![0xAA; 10],
        });
        assert_eq!(s.encrypted_client_stream(), vec![0xAA; 10]);

        // Сервер: 62 байта приветствия, дальше зашифрованное.
        let mut s = Session::new(conn);
        let h = hello();
        s.feed(TcpSeg {
            conn,
            to_server: false,
            seq: 1,
            psh: true,
            syn: false,
            payload: h,
        });
        s.feed(TcpSeg {
            conn,
            to_server: false,
            seq: 63,
            psh: true,
            syn: false,
            payload: vec![0xCC; 4],
        });
        assert_eq!(s.encrypted_server_stream(), vec![0xCC; 4]);
    }

    #[test]
    fn client_open_kind_detects_login_and_token() {
        // Пакет входа: `03 41 09 000000001 30 <resp>`.
        let login = b"\x03\x41\x09";
        assert_eq!(client_open_kind(login), Some(ClientOpen::Login));
        // Открытый заголовок токена: `84 51 2e ...`.
        let token = b"\x84\x51\x2e";
        assert_eq!(client_open_kind(token), Some(ClientOpen::Token));
        // Обычный зашифрованный GNET-пакет — не то и не другое.
        assert_eq!(client_open_kind(&[0x46, 0x05, 0x7b, 0x60]), None);
        // Короткий хвост — не ошибка, а «не открытая посылка».
        assert_eq!(client_open_kind(&[0x03]), None);
        assert_eq!(client_open_kind(&[0x84, 0x51]), None);
        assert_eq!(client_open_kind(&[]), None);
    }

    #[test]
    fn real_session_fixture_passes_the_check() {
        // Настоящий расшифрованный поток из репозитория.
        let path = "/home/user/pw-tool/examples/session/s2c.bin";
        if !std::path::Path::new(path).exists() {
            return;
        }
        let buf = std::fs::read(path).unwrap();
        let p = verify(&buf);
        assert!(p.magic > 0, "в настоящем потоке есть сессионные пакеты");
        assert!(p.chain > MIN_CHAIN, "цепочка: {}", p.chain);
        assert!(p.is_real());
    }
}
