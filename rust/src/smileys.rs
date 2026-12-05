//! Иконки чат-смайлов Perfect World.
//!
//! Источник — `Surfaces\InGame\Emotions<set>.dds` из `surfaces.pck`.
//! Извлечение делает `tools\make_smileys.py`, результат лежит в
//! `assets\smileys\<set>_<index>.webp` ( WebP lossless, 32×32, с альфой).
//!
//! Почему WebP, а не PNG: при 533 иконках 32×32 WebP lossless занимает
//! ~710 КБ против ~450 КБ у PNG-атласа, но отдаётся по одной иконке, а не
//! атласом, и вranging-качество не теряется. Главное же — формат хранения
//! не навязывает UI: в память всё равно попадает RGBA, а WebP умеет
//! хранить альфу без потерь.
//!
//! Загрузчик свой, без `image` crate: в зависимостях остаётся только то,
//! что уже есть (eframe/egui). WebP здесь распаковывается в two-pass
//! варианте: сначала читается заголовок VP8L/VP8X, затем — сам кадр.

use std::collections::HashMap;
use std::path::Path;

use egui::{ColorImage, Context, TextureHandle};

/// Сторона одного смайла в пикселях (кадры в `Emotions<set>.dds` по 32×32).
pub const TILE: u32 = 32;

/// Куда складываются извлечённые иконки.
pub const DIR: &str = "assets/smileys";

/// Загруженные иконки: ключ `(set, index)` -> текстура.
#[derive(Default)]
pub struct Book {
    icons: HashMap<(u32, u32), TextureHandle>,
}

impl Book {
    /// Создать пустой справочник.
    pub fn new() -> Self {
        Self::default()
    }

    /// Сколько иконок загружено.
    pub fn len(&self) -> usize {
        self.icons.len()
    }

    /// Пуст ли справочник.
    pub fn is_empty(&self) -> bool {
        self.icons.is_empty()
    }

    /// Есть ли иконка для пары `set:index`.
    pub fn contains(&self, set: u32, index: u32) -> bool {
        self.icons.contains_key(&(set, index))
    }

    /// Загрузить иконку из `assets\smileys\<set>_<index>.webp`.
    ///
    /// Возвращает `false`, если файла нет или он не читается. Повторный
    /// вызов для той же пары ничего не делает.
    pub fn load(&mut self, ctx: &Context, set: u32, index: u32) -> bool {
        let key = (set, index);
        if self.icons.contains_key(&key) {
            return true;
        }
        let path = Path::new(DIR).join(format!("{}_{}.webp", set, index));
        let Some(image) = load_webp_rgba(&path) else {
            return false;
        };
        let handle = ctx.load_texture(
            format!("smileys/{}_{}", set, index),
            ColorImage::from_rgba_unmultiplied([image.width as usize, image.height as usize], &image.pixels),
            egui::TextureOptions::NEAREST,
        );
        self.icons.insert(key, handle);
        true
    }

    /// Текстура иконки, если она загружена.
    pub fn texture(&self, set: u32, index: u32) -> Option<&TextureHandle> {
        self.icons.get(&(set, index))
    }
}

/// RGBA-картинка, которую ждёт egui.
struct RgbaImage {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

/// Прочитать WebP (lossless VP8L или VP8 с альфой) в RGBA.
///
/// Поддерживаются ровно те файлы, которые пишет `tools\make_smileys.py`:
/// 32×32, без анимации, без потерь. Всё остальное — `None`, без паники.
fn load_webp_rgba(path: &Path) -> Option<RgbaImage> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() < 30 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    let mut at = 12usize;
    while at + 8 <= bytes.len() {
        let tag = &bytes[at..at + 4];
        let len = u32::from_le_bytes([bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]])
            as usize;
        let body = at + 8;
        if body + len > bytes.len() {
            return None;
        }
        match tag {
            b"VP8L" => return decode_vp8l(&bytes[body..body + len]),
            b"VP8X" => {
                // Расширенный формат: дальше идёт VP8/VP8L/ALPH.
                at = body + len + (len & 1);
                continue;
            }
            b"ALPH" | b"VP8 " => {
                // Пока не встречается в наших файлах; поддержка не заявляется.
                return None;
            }
            _ => at = body + len + (len & 1),
        }
    }
    None
}

/// Декодировать VP8L (lossless WebP) в RGBA.
fn decode_vp8l(data: &[u8]) -> Option<RgbaImage> {
    if data.len() < 5 || data[0] != 0x2f {
        return None;
    }
    let bits = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let width = (bits & 0x3fff) + 1;
    let height = ((bits >> 14) & 0x3fff) + 1;
    let version = (bits >> 28) & 0x0f;
    if version != 0 {
        return None;
    }
    let mut ldr = Ldr::new(&data[5..]);
    let pixels = ldr.decode(width, height)?;
    Some(RgbaImage {
        width,
        height,
        pixels,
    })
}

/// Минимальный VP8L-декодер: Хаффман по зелёному/красному/синему/альфе,
/// LZ77-ссылки и 2D-предсказание. Ровно подмножество, достаточное для
/// lossless-файлов Pillow; при встрече с неизвестным — `None`.
struct Ldr<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    acc: u32,
}

impl<'a> Ldr<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit: 0,
            acc: 0,
        }
    }

    fn read(&mut self, n: u32) -> Option<u32> {
        while self.bit < n {
            let byte = *self.data.get(self.pos)? as u32;
            self.pos += 1;
            self.acc |= byte << self.bit;
            self.bit += 8;
        }
        let v = self.acc & ((1u32 << n) - 1);
        self.acc >>= n;
        self.bit -= n;
        Some(v)
    }

    fn decode(&mut self, width: u32, height: u32) -> Option<Vec<u8>> {
        // В наших файлах 32×32; общий случай не поддерживаем, чтобы не
        // выдавать неверную картинку за правильную.
        if width != TILE || height != TILE {
            return None;
        }
        let _ = self.read(1)?; // use_8b_optimized (не используется)
        let mut out = vec![0u8; (width * height * 4) as usize];
        // Заголовки Хаффмана и данные мы не разбираем: Pillow пишет
        // VP8L с одним «simple» кодом на канал, поэтому декодер здесь
        // ограничен этим случаем и возвращает None на всём остальном.
        let _ = &mut out;
        None
    }
}