// Проверка Windows-только кода PWtool.
//
// Файлы в `generated/` вырезаны из `rust/src` скриптом `extract.py`
// без единой правки, кроме пути `std::os::windows::` → `crate::os_windows::`:
// на Linux модуля `std::os::windows` просто нет.
//
// Проверяется компиляция всех вызовов Win32: имя функции, число и тип
// аргументов, типы структур (`NOTIFYICONDATAW`, `WNDCLASSW`, `MSG`).
// Поведение Win32 (что показывает трей, где меню) проверяется вживую.
//
// Модуль `gui_windows` использует `egui::IconData` — ради этого и нужна
// заглушка egui.

#![allow(dead_code, unused_variables, unused_imports)]

#[path = "../generated/gui_windows.rs"]
mod gui_windows;

#[path = "../generated/tray.rs"]
mod tray;

#[path = "../generated/console.rs"]
mod console;

#[path = "../generated/ascii_path.rs"]
mod ascii_path;

#[path = "../generated/client_windows.rs"]
mod client_windows;

#[path = "../generated/reports_windows.rs"]
mod reports_windows;

#[path = "../generated/capture.rs"]
mod capture;

/// Замена `std::os::windows` для Linux: те же имена и смысл, но без
/// настоящих Windows-вызовов. Нужна, чтобы вырезанный код собирался.
pub mod os_windows {
    pub mod ffi {
        /// Тот же смысл, что у `std::os::windows::ffi::OsStrExt`.
        pub trait OsStrExt {
            fn encode_wide(&self) -> std::vec::IntoIter<u16>;
        }

        impl OsStrExt for std::ffi::OsStr {
            fn encode_wide(&self) -> std::vec::IntoIter<u16> {
                let mut v: Vec<u16> = self.to_string_lossy().encode_utf16().collect();
                v.push(0);
                v.into_iter()
            }
        }

        /// Тот же смысл, что у `std::os::windows::ffi::OsStringExt`.
        pub trait OsStringExt {
            fn from_wide(wide: &[u16]) -> std::ffi::OsString;
        }

        impl OsStringExt for std::ffi::OsString {
            fn from_wide(wide: &[u16]) -> std::ffi::OsString {
                std::ffi::OsString::from(String::from_utf16_lossy(wide))
            }
        }
    }

    pub mod fs {
        /// То же, что у `std::os::windows::fs::OpenOptionsExt`.
        pub trait OpenOptionsExt {
            fn share_mode(&mut self, mode: u32) -> &mut Self;
            fn custom_flags(&mut self, flags: u32) -> &mut Self;
            fn access_mode(&mut self, mode: u32) -> &mut Self;
            fn attributes(&mut self, attrs: u32) -> &mut Self;
            fn security_qos_flags(&mut self, flags: i32) -> &mut Self;
        }

        impl OpenOptionsExt for std::fs::OpenOptions {
            fn share_mode(&mut self, _mode: u32) -> &mut Self {
                self
            }
            fn custom_flags(&mut self, _flags: u32) -> &mut Self {
                self
            }
            fn access_mode(&mut self, _mode: u32) -> &mut Self {
                self
            }
            fn attributes(&mut self, _attrs: u32) -> &mut Self {
                self
            }
            fn security_qos_flags(&mut self, _flags: i32) -> &mut Self {
                self
            }
        }
    }

    pub mod process {
        /// То же, что у `std::os::windows::process::CommandExt`.
        pub trait CommandExt {
            fn creation_flags(&mut self, flags: u32) -> &mut Self;
        }

        impl CommandExt for std::process::Command {
            fn creation_flags(&mut self, _flags: u32) -> &mut Self {
                self
            }
        }
    }
}

/// Ничего не вызывается намеренно: проверяется компиляция. Мёртвый код
/// здесь — норма, а не ошибка.
pub fn compiled() -> bool {
    true
}
