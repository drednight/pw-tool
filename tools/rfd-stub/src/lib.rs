// Заглушка `rfd` — только для проверки типов интерфейса.
//
// Настоящий rfd открывает системные диалоги; здесь нужно лишь знать
// сигнатуру: `FileDialog::new().set_directory(..).pick_folder()` и т.п.

use std::path::PathBuf;

#[derive(Clone, Debug, Default)]
pub struct FileDialog {
    directory: Option<PathBuf>,
    title: Option<String>,
    filters: Vec<String>,
}

impl FileDialog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_directory(&mut self, dir: impl Into<PathBuf>) -> &mut Self {
        self.directory = Some(dir.into());
        self
    }

    pub fn set_title(&mut self, title: impl Into<String>) -> &mut Self {
        self.title = Some(title.into());
        self
    }

    pub fn set_file_name(&mut self, _name: &str) -> &mut Self {
        self
    }

    pub fn add_filter(&mut self, name: impl Into<String>, extensions: &[&str]) -> &mut Self {
        self.filters.push(name.into());
        self.filters.extend(extensions.iter().map(|e| e.to_string()));
        self
    }

    pub fn pick_folder(&self) -> Option<PathBuf> {
        None
    }

    pub fn pick_file(&self) -> Option<PathBuf> {
        None
    }

    pub fn pick_files(&self) -> Option<Vec<PathBuf>> {
        None
    }

    pub fn pick_folders(&self) -> Option<Vec<PathBuf>> {
        None
    }

    pub fn save_file(&self) -> Option<PathBuf> {
        None
    }
}
