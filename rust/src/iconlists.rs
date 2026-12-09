//! Каталоги игровых иконок из `assets/iconlist_*` и ленивое чтение DDS-атласов.
//!
//! Списки задают порядок атласа: индекс имени `i` соответствует тайлу
//! `x = i % columns`, `y = i / columns`. Имена и координаты — доказанные
//! данные файлов клиента; привязка к сетевым ID здесь намеренно не угадывается.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use eframe::egui::{ColorImage, Context, TextureHandle, TextureOptions};

#[derive(Clone, Debug)]
pub struct Entry {
    pub index: usize,
    pub name: String,
    lower: String,
}

#[derive(Clone, Debug)]
pub struct Category {
    pub key: &'static str,
    pub title: &'static str,
    pub tile: usize,
    pub rows: usize,
    pub columns: usize,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug)]
pub struct SkillCandidate {
    pub id: u32,
    pub name: String,
    pub resource: String,
    pub pack: String,
    pub basis: String,
}

const SOURCES: [(&str, &str, &str); 5] = [
    ("guild", "Иконки гильдий", include_str!("../../assets/iconlist_guild.utf8.txt")),
    ("ivtrf", "Предметы и экипировка · женский", include_str!("../../assets/iconlist_ivtrf.utf8.txt")),
    ("ivtrm", "Предметы и экипировка · мужской", include_str!("../../assets/iconlist_ivtrm.utf8.txt")),
    ("skill", "Иконки навыков", include_str!("../../assets/iconlist_skill.utf8.txt")),
    ("state", "Состояния и эффекты", include_str!("../../assets/iconlist_state.utf8.txt")),
];

static CATEGORIES: OnceLock<Vec<Category>> = OnceLock::new();

pub fn categories() -> &'static [Category] {
    CATEGORIES
        .get_or_init(|| {
            SOURCES
                .iter()
                .filter_map(|(key, title, source)| parse_category(key, title, source))
                .collect()
        })
        .as_slice()
}

/// Кадры атласа иконок гильдий для клана: имя кадра и место в сетке.
///
/// Имя кадра — `<вариант>_<ID клана>.dds`; вариант в трафике не приходит,
/// поэтому перечисляются все кадры этого клана.
pub fn guild_frames(clan: u32) -> String {
    let Some(cat) = categories().iter().find(|c| c.key == "guild") else {
        return String::new();
    };
    let suffix = format!("_{}.dds", clan);
    let mut out = Vec::new();
    for e in &cat.entries {
        let compact: String = e.name.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.ends_with(&suffix) {
            let row = e.index / cat.columns;
            let col = e.index % cat.columns;
            out.push(format!(
                "{} (кадр {}: строка {}, столбец {})",
                compact, e.index, row, col
            ));
        }
    }
    out.join("; ")
}

fn parse_category(key: &'static str, title: &'static str, source: &str) -> Option<Category> {
    let mut lines = source.lines();
    let tile = lines.next()?.trim().parse::<usize>().ok()?;
    let tile_h = lines.next()?.trim().parse::<usize>().ok()?;
    let rows = lines.next()?.trim().parse::<usize>().ok()?;
    let columns = lines.next()?.trim().parse::<usize>().ok()?;
    if tile == 0 || tile != tile_h || rows == 0 || columns == 0 {
        return None;
    }
    let entries = lines
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .enumerate()
        .map(|(index, name)| Entry {
            index,
            name: name.to_string(),
            lower: name.to_lowercase(),
        })
        .collect();
    Some(Category {
        key,
        title,
        tile,
        rows,
        columns,
        entries,
    })
}

impl Category {
    pub fn dds_path(&self, root: &Path) -> PathBuf {
        root.join("assets").join(format!("iconlist_{}.dds", self.key))
    }

    pub fn search(&self, query: &str) -> Vec<usize> {
        let q = query.trim().to_lowercase();
        self.entries
            .iter()
            .filter(|e| q.is_empty() || e.lower.contains(&q))
            .map(|e| e.index)
            .collect()
    }

    pub fn entry(&self, index: usize) -> Option<&Entry> {
        self.entries.get(index)
    }

    pub fn coordinates(&self, index: usize) -> (usize, usize) {
        (index % self.columns, index / self.columns)
    }

    /// Сопоставить плитку с именами ресурсов из skills.db. Это всегда список
    /// кандидатов: для эффектных имён удаляются только известные суффиксы,
    /// а никаких ID по индексу атласа не вычисляется.
    pub fn skill_candidates(
        &self,
        index: usize,
        refs: &[crate::base::SkillIconRef],
    ) -> Vec<SkillCandidate> {
        let Some(entry) = self.entry(index) else {
            return Vec::new();
        };
        let target = entry.name.trim_end_matches(".dds").to_lowercase();
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for row in refs {
            if seen.contains(&row.id) {
                continue;
            }
            let mut found = None;
            for resource in row.icon.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                for (alias, basis) in skill_resource_aliases(resource) {
                    if alias == target {
                        found = Some((resource.to_string(), basis));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            if let Some((resource, basis)) = found {
                seen.insert(row.id);
                out.push(SkillCandidate {
                    id: row.id,
                    name: row.name.clone(),
                    resource,
                    pack: row.pack.clone(),
                    basis,
                });
            }
        }
        out
    }
}

fn skill_resource_aliases(resource: &str) -> Vec<(String, String)> {
    let stem = resource.trim().trim_end_matches(".dds");
    let mut aliases = vec![(stem.to_lowercase(), "имя ресурса совпало".to_string())];
    let without_digits = stem.trim_start_matches(|c: char| c.is_ascii_digit());
    if without_digits != stem {
        aliases.push((
            without_digits.to_lowercase(),
            "совпадение после удаления цифрового префикса".to_string(),
        ));
    }
    let tokens: Vec<&str> = stem.split('_').collect();
    if tokens.len() >= 2 {
        let tail = tokens[tokens.len() - 1];
        if tail.contains("击中") || tail.contains("飞行") {
            let mut base = tokens[tokens.len() - 2].to_string();
            aliases.push((
                base.to_lowercase(),
                "совпадение по основе после удаления суффикса эффекта".to_string(),
            ));
            if let Some(shorter) = base.strip_suffix('改') {
                base = shorter.to_string();
                aliases.push((
                    base.to_lowercase(),
                    "совпадение по основе после удаления суффиксов эффекта/варианта".to_string(),
                ));
            }
        } else {
            let leaf = tokens[tokens.len() - 1];
            aliases.push((
                leaf.to_lowercase(),
                "совпадение по последнему компоненту имени ресурса".to_string(),
            ));
        }
    }
    aliases
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TextureKey {
    path: PathBuf,
    tile: usize,
    index: usize,
}

/// Кеширует сжатые DDS и только те тайлы, которые реально понадобились UI.
/// Пять атласов занимают около 26 МБ; декодированные текстуры
/// ограничены FIFO-кешем, чтобы прокрутка каталога не раздувала VRAM.
pub struct DdsTextures {
    files: HashMap<PathBuf, Vec<u8>>,
    textures: HashMap<TextureKey, TextureHandle>,
    order: VecDeque<TextureKey>,
    capacity: usize,
}

impl Default for DdsTextures {
    fn default() -> Self {
        Self {
            files: HashMap::new(),
            textures: HashMap::new(),
            order: VecDeque::new(),
            capacity: 256,
        }
    }
}

impl DdsTextures {
    pub fn clear_tiles(&mut self) {
        self.textures.clear();
        self.order.clear();
    }

    pub fn tile(
        &mut self,
        ctx: &Context,
        path: &Path,
        tile: usize,
        index: usize,
    ) -> Option<TextureHandle> {
        let key = TextureKey {
            path: path.to_path_buf(),
            tile,
            index,
        };
        if let Some(handle) = self.textures.get(&key) {
            return Some(handle.clone());
        }
        if !self.files.contains_key(path) {
            self.files.insert(path.to_path_buf(), fs::read(path).ok()?);
        }
        let bytes = self.files.get(path)?;
        let image = decode_tile(bytes, tile, index).ok()?;
        let name = format!("dds:{}:{}:{}", path.display(), tile, index);
        let handle = ctx.load_texture(
            name,
            ColorImage::from_rgba_unmultiplied([tile, tile], &image),
            TextureOptions::NEAREST,
        );
        if self.textures.len() >= self.capacity {
            if let Some(old) = self.order.pop_front() {
                self.textures.remove(&old);
            }
        }
        self.order.push_back(key.clone());
        self.textures.insert(key, handle.clone());
        Some(handle)
    }
}

/// Прочитать один квадратный тайл из DDS без распаковки всего атласа.
pub fn decode_tile(bytes: &[u8], tile: usize, index: usize) -> Result<Vec<u8>, String> {
    let dds = Dds::parse(bytes)?;
    if tile == 0 || tile % 4 != 0 {
        return Err("сторона тайла DDS должна быть кратна четырём".into());
    }
    let columns = dds.width / tile;
    let rows = dds.height / tile;
    if columns == 0 || index >= columns * rows {
        return Err(format!("индекс {} вне атласа {}x{}", index, columns, rows));
    }
    let tx = index % columns;
    let ty = index / columns;
    let x0 = tx * tile;
    let y0 = ty * tile;
    let mut out = vec![0u8; tile * tile * 4];
    match dds.format {
        Format::Raw { bpp, masks } => {
            let bytes_per_pixel = bpp / 8;
            if bytes_per_pixel != 4 {
                return Err(format!("неподдерживаемая глубина DDS: {} bpp", bpp));
            }
            let row_bytes = dds.width.checked_mul(bytes_per_pixel).ok_or("DDS row overflow")?;
            for y in 0..tile {
                for x in 0..tile {
                    let src = 128 + (y0 + y) * row_bytes + (x0 + x) * bytes_per_pixel;
                    let word = u32::from_le_bytes(bytes.get(src..src + 4).ok_or("обрезанный DDS")?.try_into().unwrap());
                    let dst = (y * tile + x) * 4;
                    for (c, mask) in masks.iter().enumerate() {
                        out[dst + c] = extract_mask(word, *mask, if c == 3 { 255 } else { 0 });
                    }
                }
            }
        }
        Format::Dxt1 | Format::Dxt3 | Format::Dxt5 => {
            let block_bytes = if dds.format == Format::Dxt1 { 8 } else { 16 };
            let blocks_wide = dds.width.div_ceil(4);
            let block_x0 = x0 / 4;
            let block_y0 = y0 / 4;
            let blocks_per_tile = tile / 4;
            for by in 0..blocks_per_tile {
                for bx in 0..blocks_per_tile {
                    let block_index = (block_y0 + by) * blocks_wide + block_x0 + bx;
                    let start = 128 + block_index * block_bytes;
                    let block = bytes.get(start..start + block_bytes).ok_or("обрезанный DDS block")?;
                    let pixels = decode_block(block, dds.format)?;
                    for py in 0..4 {
                        for px in 0..4 {
                            let dst_x = bx * 4 + px;
                            let dst_y = by * 4 + py;
                            let dst = (dst_y * tile + dst_x) * 4;
                            out[dst..dst + 4].copy_from_slice(&pixels[py * 4 + px]);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Dxt1,
    Dxt3,
    Dxt5,
    Raw { bpp: usize, masks: [u32; 4] },
}

struct Dds {
    width: usize,
    height: usize,
    format: Format,
}

impl Dds {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 128 || &bytes[..4] != b"DDS " {
            return Err("не DDS или заголовок короче 128 байт".into());
        }
        let u32at = |p: usize| -> Result<u32, String> {
            Ok(u32::from_le_bytes(bytes.get(p..p + 4).ok_or("обрезанный DDS header")?.try_into().unwrap()))
        };
        if u32at(4)? != 124 {
            return Err("неверная длина DDS header".into());
        }
        let height = u32at(12)? as usize;
        let width = u32at(16)? as usize;
        if width == 0 || height == 0 {
            return Err("нулевой размер DDS".into());
        }
        let pixel_flags = u32at(80)?;
        let fourcc = u32at(84)?.to_le_bytes();
        let format = if pixel_flags & 0x4 != 0 {
            match &fourcc {
                b"DXT1" => Format::Dxt1,
                b"DXT3" => Format::Dxt3,
                b"DXT5" => Format::Dxt5,
                _ => return Err(format!("неподдерживаемый DDS FourCC: {:?}", fourcc)),
            }
        } else if pixel_flags & 0x40 != 0 {
            Format::Raw {
                bpp: u32at(88)? as usize,
                masks: [u32at(92)?, u32at(96)?, u32at(100)?, u32at(104)?],
            }
        } else {
            return Err("неподдерживаемый формат пикселей DDS".into());
        };
        Ok(Self { width, height, format })
    }
}

fn extract_mask(word: u32, mask: u32, absent: u8) -> u8 {
    if mask == 0 {
        return absent;
    }
    let shift = mask.trailing_zeros();
    let max = mask >> shift;
    let value = (word & mask) >> shift;
    ((value as u64 * 255 + max as u64 / 2) / max as u64) as u8
}

fn rgb565(v: u16) -> [u8; 3] {
    let r = ((v >> 11) & 31) as u32;
    let g = ((v >> 5) & 63) as u32;
    let b = (v & 31) as u32;
    [((r * 255 + 15) / 31) as u8, ((g * 255 + 31) / 63) as u8, ((b * 255 + 15) / 31) as u8]
}

fn color_block(bytes: &[u8], force_four: bool) -> Result<[[u8; 4]; 16], String> {
    if bytes.len() < 8 {
        return Err("короткий DXT color block".into());
    }
    let c0 = u16::from_le_bytes([bytes[0], bytes[1]]);
    let c1 = u16::from_le_bytes([bytes[2], bytes[3]]);
    let a = rgb565(c0);
    let b = rgb565(c1);
    let mut colors = [[0u8; 4]; 4];
    colors[0] = [a[0], a[1], a[2], 255];
    colors[1] = [b[0], b[1], b[2], 255];
    if force_four || c0 > c1 {
        for ch in 0..3 {
            colors[2][ch] = ((2 * colors[0][ch] as u16 + colors[1][ch] as u16) / 3) as u8;
            colors[3][ch] = ((colors[0][ch] as u16 + 2 * colors[1][ch] as u16) / 3) as u8;
        }
        colors[2][3] = 255;
        colors[3][3] = 255;
    } else {
        for ch in 0..3 {
            colors[2][ch] = ((colors[0][ch] as u16 + colors[1][ch] as u16) / 2) as u8;
        }
        colors[2][3] = 255;
        colors[3] = [0, 0, 0, 0];
    }
    let bits = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let mut out = [[0u8; 4]; 16];
    for i in 0..16 {
        out[i] = colors[((bits >> (2 * i)) & 3) as usize];
    }
    Ok(out)
}

fn decode_block(bytes: &[u8], format: Format) -> Result<[[u8; 4]; 16], String> {
    let color_at = match format {
        Format::Dxt1 => 0,
        Format::Dxt3 | Format::Dxt5 => 8,
        Format::Raw { .. } => return Err("RAW не является блочным DXT".into()),
    };
    let mut pixels = color_block(&bytes[color_at..], format != Format::Dxt1)?;
    match format {
        Format::Dxt1 => {}
        Format::Dxt3 => {
            let alpha = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            for i in 0..16 {
                let n = ((alpha >> (i * 4)) & 0x0f) as u8;
                pixels[i][3] = n * 17;
            }
        }
        Format::Dxt5 => {
            let a0 = bytes[0];
            let a1 = bytes[1];
            let mut palette = [0u8; 8];
            palette[0] = a0;
            palette[1] = a1;
            if a0 > a1 {
                for i in 1..=6 {
                    palette[i + 1] = (((7 - i) as u16 * a0 as u16 + i as u16 * a1 as u16) / 7) as u8;
                }
            } else {
                for i in 1..=4 {
                    palette[i + 1] = (((5 - i) as u16 * a0 as u16 + i as u16 * a1 as u16) / 5) as u8;
                }
                palette[6] = 0;
                palette[7] = 255;
            }
            let mut bits = 0u64;
            for (i, b) in bytes[2..8].iter().enumerate() {
                bits |= (*b as u64) << (8 * i);
            }
            for i in 0..16 {
                pixels[i][3] = palette[((bits >> (i * 3)) & 7) as usize];
            }
        }
        Format::Raw { .. } => unreachable!(),
    }
    Ok(pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_bundled_iconlist_headers_and_counts() {
        let expected = [("guild", 16, 128, 256, 13376), ("ivtrf", 32, 118, 128, 15004), ("ivtrm", 32, 118, 128, 15014), ("skill", 32, 34, 128, 4287), ("state", 16, 21, 32, 664)];
        let actual = categories();
        assert_eq!(actual.len(), expected.len());
        for (category, (key, tile, rows, cols, count)) in actual.iter().zip(expected) {
            assert_eq!(category.key, key);
            assert_eq!((category.tile, category.rows, category.columns, category.entries.len()), (tile, rows, cols, count));
            assert!(category.entries.len() <= rows * cols);
        }
    }

    #[test]
    fn skill_resource_matches_are_explicitly_candidates() {
        let skills = categories().iter().find(|c| c.key == "skill").unwrap();
        let refs = vec![
            crate::base::SkillIconRef {
                id: 420,
                name: "Стойкость".into(),
                icon: "1万剑诀".into(),
                pack: "gfx.pck(sgc)".into(),
            },
            crate::base::SkillIconRef {
                id: 2551,
                name: String::new(),
                icon: "夜影_狱龙牙_击中".into(),
                pack: "gfx.pck(sgc)".into(),
            },
        ];
        let ten_k = skills.skill_candidates(8, &refs);
        assert_eq!(ten_k.len(), 1);
        assert_eq!(ten_k[0].id, 420);
        assert_eq!(ten_k[0].basis, "совпадение после удаления цифрового префикса");
        let effect = skills.skill_candidates(1542, &refs);
        assert_eq!(effect.len(), 1);
        assert_eq!(effect[0].id, 2551);
        assert!(effect[0].basis.contains("суффикса эффекта"));
    }

    #[test]
    fn every_chat_smiley_animation_frame_decodes_from_its_dds_atlas() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/smileys/База Смайликов");
        let faces = crate::chat::default_faces();
        assert_eq!(faces.len(), 533);
        let mut atlases = HashMap::<u32, Vec<u8>>::new();
        for face in &faces {
            let atlas = atlases.entry(face.set).or_insert_with(|| {
                std::fs::read(root.join(format!("emotions{}.dds", face.set)))
                    .unwrap_or_else(|e| panic!("failed to read DDS for set {}: {}", face.set, e))
            });
            let start = face.frame.parse::<usize>().unwrap();
            let frames = face.frames.parse::<usize>().unwrap();
            for index in start..start + frames {
                let rgba = decode_tile(atlas, 32, index).unwrap_or_else(|e| {
                    panic!("set {} index {} frame {}: {}", face.set, face.index, index, e)
                });
                assert_eq!(rgba.len(), 32 * 32 * 4);
            }
        }
    }

    /// Настоящие атласы из `assets\`: DXT5 и несжатый ARGB читаются.
    /// Это проверка декодера, а не пути поиска файлов.
    #[test]
    fn real_iconlist_atlases_decode() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets");
        let guild = std::fs::read(root.join("iconlist_guild.dds")).expect("атлас гильдий");
        let tile = decode_tile(&guild, 16, 0).expect("плитка гильдии");
        assert_eq!(tile.len(), 16 * 16 * 4);
        let state = std::fs::read(root.join("iconlist_state.dds")).expect("атлас состояний");
        let tile = decode_tile(&state, 16, 0).expect("плитка состояния");
        assert_eq!(tile.len(), 16 * 16 * 4);
    }

    #[test]
    fn dxt1_red_tile_is_decoded() {        // 4x4 DXT1 block: both endpoints red, all selector bits are zero.
        let mut dds = dds_header(4, 4, *b"DXT1", 8);
        dds.extend_from_slice(&[0x00, 0xf8, 0x00, 0xf8, 0, 0, 0, 0]);
        let rgba = decode_tile(&dds, 4, 0).unwrap();
        assert_eq!(&rgba[..4], &[255, 0, 0, 255]);
    }

    fn dds_header(width: u32, height: u32, fourcc: [u8; 4], block_len: u32) -> Vec<u8> {
        let mut b = vec![0u8; 128];
        b[..4].copy_from_slice(b"DDS ");
        b[4..8].copy_from_slice(&124u32.to_le_bytes());
        b[8..12].copy_from_slice(&0x81007u32.to_le_bytes());
        b[12..16].copy_from_slice(&height.to_le_bytes());
        b[16..20].copy_from_slice(&width.to_le_bytes());
        b[20..24].copy_from_slice(&block_len.to_le_bytes());
        b[76..80].copy_from_slice(&32u32.to_le_bytes());
        b[80..84].copy_from_slice(&4u32.to_le_bytes());
        b[84..88].copy_from_slice(&u32::from_le_bytes(fourcc).to_le_bytes());
        b
    }
}
