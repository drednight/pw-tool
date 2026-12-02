// MPPC/MPPCS — тот же потоковый алгоритм, что в gnet_stage4.py.
// Словарь = весь уже распакованный поток; на границе блока он НЕ сбрасывается.

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    nbits: usize,
}

impl<'a> Bits<'a> {
    fn rd(&mut self, n: usize) -> Option<u32> {
        if self.pos + n > self.nbits {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | (((self.d[self.pos >> 3] >> (7 - (self.pos & 7))) & 1) as u32);
            self.pos += 1;
        }
        Some(v)
    }
}

enum TokErr {
    End,
    Eob,
    BadOff,
}

fn tokens(data: &[u8], pos: usize, hist: &mut Vec<u8>, nbits: usize) -> (usize, TokErr) {
    let mut br = Bits {
        d: data,
        pos,
        nbits,
    };
    macro_rules! rd {
        ($n:expr) => {
            match br.rd($n) {
                Some(v) => v,
                None => return (br.pos, TokErr::End),
            }
        };
    }
    loop {
        let ts = br.pos;
        if br.pos + 8 > nbits {
            return (br.pos, TokErr::End);
        }
        if rd!(1) == 0 {
            hist.push(rd!(7) as u8);
            continue;
        }
        if rd!(1) == 0 {
            hist.push(0x80 | rd!(7) as u8);
            continue;
        }
        let off = if rd!(1) == 1 {
            if rd!(1) == 1 {
                rd!(6)
            } else {
                rd!(8) + 64
            }
        } else {
            rd!(13) + 320
        };
        if off == 0 {
            return (br.pos, TokErr::Eob);
        }
        if off as usize > hist.len() || off > 8511 {
            return (ts, TokErr::BadOff);
        }
        let len = if rd!(1) == 0 {
            3u32
        } else {
            let mut k = 1u32;
            while rd!(1) == 1 {
                k += 1;
                if k > 20 {
                    return (ts, TokErr::BadOff);
                }
            }
            (1u32 << (k + 1)) + rd!(k as usize + 1)
        };
        for _ in 0..len {
            let l = hist.len();
            let b = hist[l - off as usize];
            hist.push(b);
        }
    }
}

pub fn decode_chunk(data: &[u8], out: &mut Vec<u8>) -> (usize, usize) {
    decode_chunk_inner(data, out, false)
}

/// Подробная статистика разбора блоков MPPC.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChunkStats {
    /// Сколько блоков разобрано без сбоя.
    pub blocks: usize,
    /// Сколько блоков оказалось испорченными.
    pub bad: usize,
    /// Сколько испорченных блоков было ПОСЛЕ первого удачного.
    ///
    /// Испорченные блоки в самом начале — это норма для потока, начатого
    /// с середины соединения: словарь MPPC пуст, первые ссылки не находят
    /// адресата. А вот сбой после первых удачных блоков — признак того, что
    /// ключ или выравнивание неверные.
    pub bad_after_good: usize,
}

/// То же, но с восстановлением после сбоя.
///
/// Обычный `decode_chunk` при первой же испорченной ссылке прекращает
/// разбор — это правильно для потока, начатого с рукопожатия. Но если запись
/// началась с середины соединения, словарь MPPC пустой, первые же ссылки
/// не находят адресата, и весь поток теряется.
///
/// В режиме восстановления такой блок пропускается, разбор продолжается со
/// следующего байта, а число пропущенных блоков возвращается вторым числом.
/// Пропущенное видно в отчёте, а не прячется.
pub fn decode_chunk_resync(data: &[u8], out: &mut Vec<u8>) -> (usize, usize) {
    decode_chunk_inner(data, out, true)
}

/// Разбор с восстановлением и подробной статистикой.
pub fn decode_chunk_resync_stats(data: &[u8], out: &mut Vec<u8>) -> ChunkStats {
    let mut st = ChunkStats::default();
    decode_chunk_detail(data, out, true, &mut st);
    st
}

fn decode_chunk_inner(data: &[u8], out: &mut Vec<u8>, resync: bool) -> (usize, usize) {
    let mut st = ChunkStats::default();
    decode_chunk_detail(data, out, resync, &mut st);
    (st.blocks, st.bad)
}

/// Разбор блоков MPPC с подробной статистикой.
///
/// Единственная разница с `decode_chunk_inner` — считаются отдельно
/// испорченные блоки после первого удачного: по ним видно, что выравнивание
/// ключа верное, а поток просто начинается не с начала.
fn decode_chunk_detail(
    data: &[u8],
    out: &mut Vec<u8>,
    resync: bool,
    st: &mut ChunkStats,
) {
    decode_chunk_detail_bounds(data, out, resync, st, None);
}

/// Разбор блоков MPPC с указанием границ блоков в потоке.
///
/// Границы нужны, чтобы проверить важную вещь: начинается ли TCP-чанк с
/// границы блока MPPC. Если не начинается, такой чанк нельзя разбирать
/// отдельно — битовый поток продолжается с середины блока.
///
/// Возвращает, сколько байт из `data` разобрано: остальное — хвост
/// недописанного блока.
fn decode_chunk_detail_bounds(
    data: &[u8],
    out: &mut Vec<u8>,
    resync: bool,
    st: &mut ChunkStats,
    mut bounds: Option<&mut Vec<usize>>,
) -> usize {
    let nbits = data.len() * 8;
    let mut pos = 0usize;
    // Считаем ЭПИЗОДЫ повреждения, а не каждый байт перебора: после сбоя
    // декодер идёт по потоку байт за байтом, пока не найдёт целый блок, и
    // один пропущенный участок — это один сбой, а не сотня.
    let mut in_bad = false;
    while pos + 8 <= nbits {
        // Словарь MPPC — весь уже распакованный поток, поэтому декодируем
        // прямо в `out`, а не в копию. Раньше здесь клонировался весь выход
        // на каждый блок: на больших записях это давало квадратичное время.
        let (p, err) = tokens(data, pos, out, nbits);
        match err {
            TokErr::Eob => {
                st.blocks += 1;
                in_bad = false;
                pos = (p + 7) / 8 * 8;
                if let Some(b) = bounds.as_deref_mut() {
                    b.push(pos / 8);
                }
            }
            TokErr::End => break,
            TokErr::BadOff => {
                if !in_bad {
                    st.bad += 1;
                    if st.blocks > 0 {
                        st.bad_after_good += 1;
                    }
                    in_bad = true;
                }
                if !resync {
                    break;
                }
                // Пропускаем испорченный блок и ищем следующий: граница
                // целого байта после начала сбойного блока.
                let next = (p / 8 + 1) * 8;
                if next <= pos {
                    break;
                }
                pos = next;
            }
        }
    }
    pos / 8
}

/// Разбор блоков MPPC с восстановлением и списком границ блоков.
///
/// Граница блока — это смещение в потоке, где заканчивается блок MPPC.
/// TCP-чанк, начинающийся не с границы, нельзя разбирать отдельно.
pub fn decode_chunk_resync_bounds(
    data: &[u8],
    out: &mut Vec<u8>,
    bounds: &mut Vec<usize>,
) -> (ChunkStats, usize) {
    let mut st = ChunkStats::default();
    let used = decode_chunk_detail_bounds(data, out, true, &mut st, Some(&mut *bounds));
    (st, used)
}

/// Разбиратель потока MPPC, который переживает разрывы между TCP-чанками.
///
/// Блок MPPC не обязан помещаться в один чанк: тогда хвост блока переносится
/// в следующий. Если каждый чанк разбирать отдельно, битовый поток сбивается,
/// и дальше идёт мусор — причём БЕЗ всякой ошибки: словарь к этому моменту
/// уже большой, и любой сдвиг в него попадает. В реальной записи так рвутся
/// единицы TCP-чанков, и после такой точки серверный поток перестаёт быть
/// разбираемым, хотя разбор «успешно» сообщает о ноль ошибок.
pub struct Stream {
    /// Неразобранный хвост: байты от границы последнего целого блока.
    tail: Vec<u8>,
    /// Распакованные данные.
    pub out: Vec<u8>,
    /// Статистика разбора.
    pub st: ChunkStats,
}

impl Default for Stream {
    fn default() -> Self {
        Self::new()
    }
}

impl Stream {
    pub fn new() -> Self {
        Self {
            tail: Vec::new(),
            out: Vec::new(),
            st: ChunkStats::default(),
        }
    }

    /// Добавить очередной кусок зашифрованного потока.
    ///
    /// Возвращает, сколько байт распаковано на этот кусок.
    pub fn push(&mut self, data: &[u8]) -> usize {
        self.tail.extend_from_slice(data);
        let before = self.out.len();
        let nbits = self.tail.len() * 8;
        let mut pos = 0usize;
        // Эпизод повреждения считается один раз: после сбоя декодер идёт по
        // потоку байт за байтом, пока не найдёт целый блок.
        let mut in_bad = false;
        loop {
            if pos + 8 > nbits {
                break;
            }
            // Граница завершённых блоков: всё, что распакуется из текущего
            // блока, попадёт в выход только если блок дописан целиком.
            let mark = self.out.len();
            let (p, err) = tokens(&self.tail, pos, &mut self.out, nbits);
            match err {
                TokErr::Eob => {
                    self.st.blocks += 1;
                    in_bad = false;
                    pos = (p + 7) / 8 * 8;
                }
                TokErr::End => {
                    // Блок не дописан — его данные не в выходе, а ждут
                    // продолжения в следующем куске.
                    self.out.truncate(mark);
                    break;
                }
                TokErr::BadOff => {
                    self.out.truncate(mark);
                    if !in_bad {
                        self.st.bad += 1;
                        if self.st.blocks > 0 {
                            self.st.bad_after_good += 1;
                        }
                        in_bad = true;
                    }
                    // Пропускаем испорченный блок и ищем следующий: граница
                    // целого байта после начала сбойного блока.
                    let next = (p / 8 + 1) * 8;
                    if next <= pos {
                        break;
                    }
                    pos = next;
                }
            }
        }
        // Неразобранным остаётся хвост недописанного блока — он уедет в
        // следующий кусок.
        let used = pos / 8;
        if used > 0 {
            self.tail.drain(..used);
        }
        self.out.len() - before
    }

    /// Сколько байт ещё ждут продолжения блока.
    pub fn pending(&self) -> usize {
        self.tail.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Писатель битов: поток MPPC собирается по битам, а не по байтам.
    struct BitWriter {
        out: Vec<u8>,
        cur: u8,
        n: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                cur: 0,
                n: 0,
            }
        }

        fn bit(&mut self, b: u32) {
            self.cur = (self.cur << 1) | ((b & 1) as u8);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.cur);
                self.cur = 0;
                self.n = 0;
            }
        }

        fn bits(&mut self, v: u32, n: u32) {
            for i in (0..n).rev() {
                self.bit((v >> i) & 1);
            }
        }

        /// Литерал: бит 0 и 7 бит значения.
        fn literal(&mut self, b: u8) {
            self.bit(0);
            self.bits(b as u32 & 0x7f, 7);
        }

        /// Литерал со старшим битом: биты 1, 0 и 7 бит значения.
        fn literal_hi(&mut self, b: u8) {
            self.bit(1);
            self.bit(0);
            self.bits(b as u32 & 0x7f, 7);
        }

        /// Конец блока: 1, 1, 1, 1 и шесть нулевых бит смещения.
        fn eob(&mut self) {
            self.bit(1);
            self.bit(1);
            self.bit(1);
            self.bit(1);
            self.bits(0, 6);
        }

        /// Ссылка с заведомо недопустимым смещением.
        fn bad_ref(&mut self) {
            self.bit(1);
            self.bit(1);
            self.bit(0);
            // 13 бит смещения + 320 — всегда больше словаря.
            self.bits(0x1fff, 13);
        }

        fn finish(mut self) -> Vec<u8> {
            if self.n > 0 {
                self.cur <<= 8 - self.n;
                self.out.push(self.cur);
            }
            self.out
        }
    }

    #[test]
    fn clean_stream_has_no_bad_blocks() {
        let mut w = BitWriter::new();
        for b in b"clean stream" {
            w.literal(*b);
        }
        w.eob();
        let data = w.finish();
        let mut out = Vec::new();
        let st = decode_chunk_resync_stats(&data, &mut out);
        assert_eq!(st.bad, 0, "чистый поток не должен давать сбоев");
        assert_eq!(st.bad_after_good, 0);
        assert_eq!(st.blocks, 1);
        assert_eq!(out, b"clean stream");
    }

    #[test]
    fn plain_decode_stops_at_bad_reference() {
        let mut w = BitWriter::new();
        for b in b"hello" {
            w.literal(*b);
        }
        w.bad_ref();
        for b in b"world" {
            w.literal(*b);
        }
        w.eob();
        let data = w.finish();
        let mut out = Vec::new();
        let (blocks, bad) = decode_chunk(&data, &mut out);
        assert!(bad > 0, "испорченная ссылка должна быть замечена");
        assert_eq!(blocks, 0, "после сбоя обычный разбор не продолжается");
        assert_eq!(out, b"hello", "после сбоя вывод обрывается");
    }

    #[test]
    fn resync_continues_after_bad_reference() {
        let mut w = BitWriter::new();
        for b in b"hello" {
            w.literal(*b);
        }
        w.bad_ref();
        for b in b"world" {
            w.literal(*b);
        }
        w.eob();
        let data = w.finish();
        let mut out = Vec::new();
        let st = decode_chunk_resync_stats(&data, &mut out);
        assert!(st.bad > 0, "испорченная ссылка должна быть замечена");
        assert!(
            st.blocks > 0,
            "после сбоя разбор должен продолжиться, а не остановиться"
        );
        assert_eq!(out, b"helloworld", "поток должен дочитаться целиком");
    }

    #[test]
    fn bad_after_good_is_counted_separately() {
        // Сбой идёт уже после успешного блока — это признак неверного ключа.
        let mut w = BitWriter::new();
        for b in b"abc" {
            w.literal(*b);
        }
        w.eob();
        w.bad_ref();
        let data = w.finish();
        let mut out = Vec::new();
        let st = decode_chunk_resync_stats(&data, &mut out);
        assert!(st.blocks > 0, "до сбоя был удачный блок");
        assert!(
            st.bad_after_good > 0,
            "сбой после удачных блоков должен считаться отдельно"
        );
    }

    #[test]
    fn bad_before_good_is_not_counted_as_after_good() {
        // Сбой в самом начале — норма для потока, начатого с середины.
        let mut w = BitWriter::new();
        w.bad_ref();
        for b in b"abc" {
            w.literal(*b);
        }
        w.eob();
        let data = w.finish();
        let mut out = Vec::new();
        let st = decode_chunk_resync_stats(&data, &mut out);
        assert!(st.bad > 0);
        assert_eq!(
            st.bad_after_good, 0,
            "сбой в начале не должен считаться сбоем после удачных блоков"
        );
        assert_eq!(out, b"abc");
    }

    #[test]
    fn literal_with_high_bit_is_kept() {
        let mut w = BitWriter::new();
        w.literal_hi(0x55);
        w.eob();
        let data = w.finish();
        let mut out = Vec::new();
        let st = decode_chunk_resync_stats(&data, &mut out);
        assert_eq!(st.bad, 0);
        assert_eq!(out, vec![0x80 | 0x55]);
    }

    /// Блок MPPC, разорванный на части, должен собраться целиком.
    ///
    /// Это главная причина, по которой серверный поток нельзя разбирать по
    /// TCP-чанкам: блок может не поместиться в чанк, и его хвост переезжает
    /// в следующий. При разборе по чанкам битовый поток сбивается — и молча.
    #[test]
    fn stream_decoder_survives_block_split_across_chunks() {
        let mut w = BitWriter::new();
        for b in b"the quick brown fox" {
            w.literal(*b);
        }
        w.eob();
        let data = w.finish();

        // Режем поток на куски по 3 байта — блок гарантированно разорван.
        let mut dec = Stream::new();
        for piece in data.chunks(3) {
            dec.push(piece);
        }
        assert_eq!(dec.st.blocks, 1, "блок должен собраться целиком");
        assert_eq!(dec.st.bad, 0, "разрыв блока не должен считаться сбоем");
        assert_eq!(dec.out, b"the quick brown fox");
    }

    /// Разбор по кускам должен давать ровно то же, что разбор целиком.
    #[test]
    fn stream_decoder_matches_whole_stream_decode() {
        let mut w = BitWriter::new();
        for i in 0..64u8 {
            w.literal(i.wrapping_mul(7));
        }
        w.eob();
        for i in 0..64u8 {
            w.literal(i.wrapping_add(3));
        }
        w.eob();
        let data = w.finish();

        let mut whole = Vec::new();
        let st = decode_chunk_resync_stats(&data, &mut whole);

        for step in [1usize, 2, 5, 7, 16] {
            let mut dec = Stream::new();
            for piece in data.chunks(step) {
                dec.push(piece);
            }
            assert_eq!(dec.out, whole, "разбор по кускам по {step} байт разошёлся");
            assert_eq!(dec.st.blocks, st.blocks);
            assert_eq!(dec.st.bad, st.bad);
        }
    }

    /// Длинный мусорный участок — это ОДИН сбой, а не сотня.
    ///
    /// Иначе счётчик сбоев взрывается на любой потере пакетов, и ключ
    /// отбраковывается зря.
    #[test]
    fn long_garbage_counts_as_one_bad_episode() {
        let mut w = BitWriter::new();
        for b in b"abc" {
            w.literal(*b);
        }
        w.eob();
        w.bad_ref();
        // Мусор: после сбоя декодер пойдёт по потоку байт за байтом.
        for _ in 0..60 {
            w.bits(0x3f, 8);
        }
        w.eob();
        let data = w.finish();
        let mut out = Vec::new();
        let st = decode_chunk_resync_stats(&data, &mut out);
        assert!(st.blocks > 0, "до мусора был удачный блок");
        assert!(
            st.bad <= 3,
            "длинный мусор — это один-два эпизода сбоя, а не {}",
            st.bad
        );
    }

    /// Незавершённый блок не должен попадать в выход: он ждёт продолжения.
    #[test]
    fn stream_decoder_keeps_incomplete_block_out_of_output() {
        let mut w = BitWriter::new();
        for b in b"abcdefgh" {
            w.literal(*b);
        }
        w.eob();
        let data = w.finish();

        let mut dec = Stream::new();
        dec.push(&data[..data.len() - 2]);
        assert!(
            dec.out.is_empty(),
            "недописанный блок не должен попасть в выход"
        );
        assert!(dec.pending() > 0, "хвост блока должен ждать продолжения");
        dec.push(&data[data.len() - 2..]);
        assert_eq!(dec.out, b"abcdefgh");
        assert_eq!(dec.st.blocks, 1);
    }
}
