//! PWtool Setup — подготовка окружения перехвата трафика.
//!
//! Отдельная маленькая программа, у которой **нет** зависимости от
//! `wpcap.dll`. Это принципиально: основной `pwtool.exe` линкуется с
//! импорт-библиотекой `wpcap.lib`, поэтому без Npcap он вообще не
//! запускается (Windows показывает «wpcap.dll не найден»).
//!
//! Что делает программа:
//!   1. Ищет `wpcap.dll` рядом с программой и в системных папках.
//!   2. Если его нет — скачивает официальный установщик Npcap с npcap.com
//!      и запускает его с правами администратора и ключом
//!      `/winpcap_mode=yes` (режим «WinPcap API compatible mode»).
//!   3. Проверяет, что библиотека грузится и отвечает.
//!   4. Копирует `wpcap.dll` и `Packet.dll` рядом с `pwtool.exe`,
//!      чтобы они находились независимо от PATH.
//!   5. Запускает `pwtool.exe`.
//!
//! Ключи:
//!   --check          только показать состояние, ничего не менять
//!   --silent         тихая установка (/S) — доступна в Npcap OEM
//!   --no-launch      не запускать pwtool.exe в конце
//!   --npcap-version  версия установщика Npcap (по умолчанию 1.90)

use std::path::{Path, PathBuf};
use std::process::Command;

const NPCAP_VERSION_DEFAULT: &str = "1.90";
const NPCAP_URL: &str = "https://npcap.com/dist/npcap-";
const TARGET_DLLS: [&str; 2] = ["wpcap.dll", "Packet.dll"];

fn main() {
    let code = run();
    std::process::exit(code);
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().any(|a| a == name);
    let silent = flag("--silent") || flag("-s");
    let check_only = flag("--check") || flag("-c");
    let no_launch = flag("--no-launch");
    let version = args
        .windows(2)
        .find(|w| w[0] == "--npcap-version")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| NPCAP_VERSION_DEFAULT.to_string());

    println!();
    println!("  PWtool — подготовка окружения перехвата");
    println!("  ----------------------------------------");

    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("pwtool-setup.exe"));
    let app_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    match find_wpcap(&app_dir) {
        Some(p) => {
            println!("  wpcap.dll найден: {}", p.display());
            if let Err(e) = verify(&p) {
                println!("  [!] библиотека не загружается: {}", e);
                println!("      возможно, установлен старый или сломанный Npcap");
                return 2;
            }
            println!("  [ok] библиотека работает");
        }
        None => {
            println!("  wpcap.dll не найден — нужен Npcap");
            if check_only {
                println!();
                println!("  Установите Npcap: https://npcap.com/");
                return 1;
            }
            match install_npcap(&version, silent) {
                Ok(()) => {}
                Err(e) => {
                    println!("  [x] {}", e);
                    return 1;
                }
            }
            let Some(p) = find_wpcap(&app_dir) else {
                println!("  [x] после установки wpcap.dll всё ещё не найден");
                println!("      проверьте, что установщик Npcap завершился успешно");
                return 1;
            };
            match verify(&p) {
                Ok(v) => println!("  [ok] wpcap.dll загружается: {}", v),
                Err(e) => {
                    println!("  [x] wpcap.dll не загружается: {}", e);
                    println!("      перезапустите программу от имени администратора");
                    return 2;
                }
            }
        }
    }

    // Копируем библиотеки рядом с программой, чтобы они находились
    // независимо от переменной PATH и настроек Npcap.
    if let Some(src) = find_wpcap(&app_dir) {
        if let Some(dir) = src.parent() {
            match copy_dlls(dir, &app_dir) {
                Ok(n) => println!("  [ok] скопировано файлов рядом с программой: {}", n),
                Err(e) => println!("  [!] копирование не удалось: {}", e),
            }
        }
    }

    let pwtool = app_dir.join("pwtool.exe");
    if check_only {
        println!();
        println!("  Проверка завершена.");
        return 0;
    }

    if !no_launch {
        if pwtool.exists() {
            println!("  запуск pwtool.exe ...");
            if let Err(e) = launch(&pwtool, &app_dir) {
                println!("  [!] не удалось запустить pwtool.exe: {}", e);
                return 1;
            }
        } else {
            println!("  [!] рядом не найден pwtool.exe (ищем в {})", app_dir.display());
        }
    }

    println!();
    println!("  Готово.");
    println!();
    0
}

/// Найти wpcap.dll: сначала рядом с программой, потом в системе.
fn find_wpcap(app_dir: &Path) -> Option<PathBuf> {
    let sys = system32();
    let candidates = [
        app_dir.join("wpcap.dll"),
        sys.join("wpcap.dll"),
        sys.join("Npcap").join("wpcap.dll"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

/// Системная папка Windows (например C:\Windows\System32).
fn system32() -> PathBuf {
    let win = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(win).join("System32")
}

/// Скопировать wpcap.dll и Packet.dll в папку программы.
fn copy_dlls(from: &Path, to: &Path) -> Result<usize, String> {
    let mut n = 0;
    for name in TARGET_DLLS {
        let src = from.join(name);
        if !src.exists() {
            continue;
        }
        let dst = to.join(name);
        if src == dst {
            continue;
        }
        std::fs::copy(&src, &dst)
            .map_err(|e| format!("{}: {}", name, e))?;
        n += 1;
    }
    Ok(n)
}

/// Проверить, что библиотека грузится и отвечает на pcap_version.
#[cfg(windows)]
fn verify(path: &Path) -> Result<String, String> {
    use std::ffi::CStr;
    use std::os::raw::c_char;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        FreeLibrary, GetProcAddress, LoadLibraryW,
    };

    type PcapVersion = unsafe extern "system" fn() -> *const c_char;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let module = unsafe { LoadLibraryW(wide.as_ptr()) };
    if module.is_null() {
        return Err(format!(
            "не удалось загрузить {} (код {})",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let proc = unsafe { GetProcAddress(module, b"pcap_version\0".as_ptr()) };
    let result = match proc {
        None => Err("в библиотеке нет функции pcap_version — это не wpcap".to_string()),
        Some(p) => {
            let f: PcapVersion = unsafe { std::mem::transmute(p) };
            let v = unsafe { f() };
            if v.is_null() {
                Err("pcap_version вернула пустой результат".to_string())
            } else {
                let s = unsafe { CStr::from_ptr(v) }.to_string_lossy().into_owned();
                Ok(s)
            }
        }
    };
    unsafe {
        FreeLibrary(module);
    }
    result
}

#[cfg(not(windows))]
fn verify(path: &Path) -> Result<String, String> {
    let _ = path;
    Err("проверка возможна только в Windows".to_string())
}

/// Скачать установщик Npcap и запустить его с правами администратора.
fn install_npcap(version: &str, silent: bool) -> Result<(), String> {
    let temp = std::env::temp_dir();
    let exe = temp.join(format!("npcap-{}.exe", version));

    if !exe.exists() {
        println!("  скачивание установщика Npcap {} ...", version);
        let urls = [
            format!("{}{}.exe", NPCAP_URL, version),
            format!("{}latest.exe", NPCAP_URL),
        ];
        let mut last_err = String::new();
        let mut ok = false;
        for u in urls {
            match download(&u, &exe) {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(e) => last_err = e,
            }
        }
        if !ok {
            return Err(format!(
                "не удалось скачать установщик ({})\n     скачайте его вручную с https://npcap.com/ и запустите",
                last_err
            ));
        }
    }
    println!("  [ok] установщик скачан: {}", exe.display());

    println!("  запуск установщика (нужны права администратора) ...");
    let mut args = vec!["/winpcap_mode=yes".to_string(), "/admin_only=no".to_string()];
    if silent {
        args.push("/S".to_string());
    }
    let code = run_elevated(&exe, &args)?;
    println!("  код установщика: {}", code);
    match code {
        0 | 3010 | 350 => Ok(()),
        1633 => Err("Npcap не поддерживает эту систему".to_string()),
        1618 => Err("другая установка уже выполняется — дождитесь её окончания".to_string()),
        1 => Err("установка отменена пользователем".to_string()),
        other => Err(format!("установщик завершился с кодом {}", other)),
    }
}

/// Скачать файл через PowerShell (на Windows он есть всегда).
fn download(url: &str, dest: &Path) -> Result<(), String> {
    let ps = format!(
        "$ProgressPreference='SilentlyContinue'; \
         [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
         Invoke-WebRequest -Uri '{}' -OutFile '{}' -UseBasicParsing",
        url.replace('\'', "''"),
        dest.display().to_string().replace('\'', "''")
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps.as_str()])
        .output()
        .map_err(|e| format!("не удалось запустить PowerShell: {}", e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{}",
            String::from_utf8_lossy(&out.stderr).trim().to_string()
        ))
    }
}

/// Запустить программу с повышенными правами и дождаться завершения.
fn run_elevated(exe: &Path, args: &[String]) -> Result<i32, String> {
    let arglist = args
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    let ps = format!(
        "$p = Start-Process -FilePath '{}' -ArgumentList @({}) -Verb RunAs -Wait -PassThru; \
         exit $p.ExitCode",
        exe.display().to_string().replace('\'', "''"),
        arglist
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps.as_str()])
        .output()
        .map_err(|e| format!("не удалось запустить PowerShell: {}", e))?;
    if out.status.success() {
        Ok(out.status.code().unwrap_or(0))
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let low = err.to_lowercase();
        if low.contains("canceled") || low.contains("отмен") || low.contains("admin") {
            Err("нужны права администратора: разрешите запрос UAC".to_string())
        } else {
            Err(format!("не удалось запустить установщик: {}", err))
        }
    }
}

/// Запустить pwtool.exe.
fn launch(exe: &Path, dir: &Path) -> Result<(), String> {
    Command::new(exe)
        .current_dir(dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}
