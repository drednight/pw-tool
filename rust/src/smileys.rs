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
//! WebP декодируется `image` crate с включённой поддержкой этого формата; в
//! egui передаётся обычный RGBA-буфер.

use std::collections::HashMap;
use std::path::Path;

use eframe::egui::{ColorImage, Context, TextureHandle, TextureOptions};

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
            TextureOptions::NEAREST,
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

/// Прочитать WebP в RGBA; неизвестный или повреждённый файл пропускается.
fn load_webp_rgba(path: &Path) -> Option<RgbaImage> {
    let bytes = std::fs::read(path).ok()?;
    let image = image::load_from_memory_with_format(&bytes, image::ImageFormat::WebP).ok()?;
    let rgba = image.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width != TILE || height != TILE {
        return None;
    }
    Some(RgbaImage {
        width,
        height,
        pixels: rgba.into_raw(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_shipped_webp_icons_decode_as_rgba_tiles() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/smileys");
        let mut count = 0;
        for entry in std::fs::read_dir(root).expect("assets/smileys exists") {
            let path = entry.expect("directory entry").path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("webp")
                || path.file_name().and_then(|name| name.to_str()) == Some("atlas.webp")
            {
                continue;
            }
            let image = load_webp_rgba(&path)
                .unwrap_or_else(|| panic!("failed to decode {}", path.display()));
            assert_eq!((image.width, image.height), (TILE, TILE));
            assert_eq!(image.pixels.len(), (TILE * TILE * 4) as usize);
            count += 1;
        }
        assert_eq!(count, 533, "unexpected number of shipped smiley tiles");
    }
}
