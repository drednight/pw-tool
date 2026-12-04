// SQLite без внешних crate: библиотека подгружается во время выполнения.
//
// Почему так: sqlite3 не входит в стандартную поставку Rust, а crates.io
// для этой сборки недоступен. Но сама библиотека уже есть в системе:
//   * Windows — `winsqlite3.dll` (входит в Windows 10 1803 и новее,
//     Windows Server 2019 и новее). Ничего устанавливать не нужно.
//   * Windows 7/8.1 — той же DLL нет; тогда можно положить `sqlite3.dll`
//     рядом с программой, и она подхватится первой.
//   * Linux/macOS — системная `libsqlite3`.
//
// Обёртка намеренно маленькая: только то, что нужно базе PWtool —
// выполнить SQL, связать параметры и прочитать результат. Никаких
// обёрток над ORM и без SQL-строителя: запросы пишутся прямо здесь.

use std::ffi::{c_char, c_double, c_int, c_void, CStr, CString};
use std::path::Path;
use std::sync::OnceLock;

/// Указатель на соединение или на подготовленный запрос.
type Handle = *mut c_void;

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;

const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_URI: c_int = 0x0000_0040;
const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

const SQLITE_INTEGER: c_int = 1;
const SQLITE_FLOAT: c_int = 2;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;
const SQLITE_NULL: c_int = 5;

/// Значение, полученное из результата запроса.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

impl Value {
    /// Значение как текст — для показа и поиска.
    pub fn as_text(&self) -> String {
        match self {
            Value::Null => String::new(),
            Value::Int(v) => v.to_string(),
            Value::Real(v) => v.to_string(),
            Value::Text(v) => v.clone(),
        }
    }

    /// Значение как число; текст тоже приводится, если это возможно.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Null => None,
            Value::Int(v) => Some(*v as f64),
            Value::Real(v) => Some(*v),
            Value::Text(v) => v.trim().parse().ok(),
        }
    }

    /// Значение как целое.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Null => None,
            Value::Int(v) => Some(*v),
            Value::Real(v) => Some(*v as i64),
            Value::Text(v) => v.trim().parse().ok(),
        }
    }
}

/// Набор функций SQLite, найденных в системной библиотеке.
#[allow(non_snake_case)]
struct Api {
    open_v2: unsafe extern "C" fn(*const c_char, *mut Handle, c_int, *const c_char) -> c_int,
    close_v2: unsafe extern "C" fn(Handle) -> c_int,
    errmsg: unsafe extern "C" fn(Handle) -> *const c_char,
    exec: unsafe extern "C" fn(
        Handle,
        *const c_char,
        *mut c_void,
        *mut c_void,
        *mut *mut c_char,
    ) -> c_int,
    prepare_v2: unsafe extern "C" fn(
        Handle,
        *const c_char,
        c_int,
        *mut Handle,
        *mut *const c_char,
    ) -> c_int,
    step: unsafe extern "C" fn(Handle) -> c_int,
    finalize: unsafe extern "C" fn(Handle) -> c_int,
    reset: unsafe extern "C" fn(Handle) -> c_int,
    bind_text: unsafe extern "C" fn(Handle, c_int, *const c_char, c_int, *mut c_void) -> c_int,
    bind_int64: unsafe extern "C" fn(Handle, c_int, i64) -> c_int,
    bind_double: unsafe extern "C" fn(Handle, c_int, c_double) -> c_int,
    bind_null: unsafe extern "C" fn(Handle, c_int) -> c_int,
    column_count: unsafe extern "C" fn(Handle) -> c_int,
    column_type: unsafe extern "C" fn(Handle, c_int) -> c_int,
    column_text: unsafe extern "C" fn(Handle, c_int) -> *const c_char,
    column_int64: unsafe extern "C" fn(Handle, c_int) -> i64,
    column_double: unsafe extern "C" fn(Handle, c_int) -> c_double,
    libversion: unsafe extern "C" fn() -> *const c_char,
    last_insert_rowid: unsafe extern "C" fn(Handle) -> i64,
    busy_timeout: unsafe extern "C" fn(Handle, c_int) -> c_int,
    free: unsafe extern "C" fn(*mut c_void),
}

/// SQLite грузится один раз на всю программу.
static API: OnceLock<Result<Api, String>> = OnceLock::new();
/// Какая библиотека подхватилась — показываем в интерфейсе.
static SOURCE: OnceLock<String> = OnceLock::new();

/// Подгрузка библиотеки и поиск нужных функций.
fn api() -> Result<&'static Api, String> {
    match API.get_or_init(load_api) {
        Ok(a) => Ok(a),
        Err(e) => Err(e.clone()),
    }
}

/// Подходит ли система для SQL-базы.
pub fn available() -> bool {
    api().is_ok()
}

/// Версия загруженной SQLite — для показа в интерфейсе.
pub fn version() -> String {
    match api() {
        Ok(a) => unsafe {
            let p = (a.libversion)();
            if p.is_null() {
                "неизвестно".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        },
        Err(_) => "нет".to_string(),
    }
}

/// Откуда взялась библиотека: «winsqlite3.dll», «libsqlite3.so.0» и т.п.
pub fn library() -> String {
    SOURCE.get().cloned().unwrap_or_else(|| "нет".to_string())
}

/// Строка из указателя C.
unsafe fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

// ─────────────────────────────── загрузка ───────────────────────────────

/// Загрузка DLL и поиск символов в Windows.
#[cfg(windows)]
mod loader {
    use super::c_void;

    // kernel32 объявляем сами: так не зависим от версии windows-sys.
    // Блок объявлен как `unsafe extern`: функции из DLL вызываются только
    // внутри `unsafe`, и компилятор проверяет это сам.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
        pub fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    }
}

#[cfg(windows)]
fn load_api() -> Result<Api, String> {
    use loader::LoadLibraryW;

    // Сначала своя `sqlite3.dll` рядом с программой — так можно обновить
    // SQLite или запуститься на Windows 7/8.1, где системной DLL нет.
    // Потом системная `winsqlite3.dll`.
    let mut candidates: Vec<(Vec<u16>, String)> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let name = format!("{}\\sqlite3.dll", dir.display());
            candidates.push((wide(&name), name.clone()));
        }
    }
    candidates.push((wide("winsqlite3.dll"), "winsqlite3.dll".into()));

    let mut last = String::new();
    for (path, name) in candidates {
        let handle = unsafe { LoadLibraryW(path.as_ptr()) };
        if handle.is_null() {
            last = format!("не найдена {}", name);
            continue;
        }
        match resolve(handle) {
            Ok(api) => {
                let _ = SOURCE.set(name);
                return Ok(api);
            }
            Err(e) => last = e,
        }
    }
    Err(if last.is_empty() {
        "SQLite не найдена в системе".to_string()
    } else {
        format!("SQLite недоступна: {}", last)
    })
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(not(windows))]
fn load_api() -> Result<Api, String> {
    // dlopen есть в libc начиная с glibc 2.34 и в libSystem на macOS.
    // Символы ищутся без #[link]: линкер сам подставит нужную библиотеку.
    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    }
    const RTLD_NOW: c_int = 2;

    let mut last = String::new();
    for name in [
        "libsqlite3.so.0",
        "libsqlite3.so",
        "libsqlite3.0.dylib",
        "libsqlite3.dylib",
    ] {
        let c = match CString::new(name) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let handle = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
        if handle.is_null() {
            last = format!("не найдена {}", name);
            continue;
        }
        match resolve(handle) {
            Ok(api) => {
                let _ = SOURCE.set(name.to_string());
                return Ok(api);
            }
            Err(e) => last = e,
        }
    }
    Err(format!("SQLite недоступна: {}", last))
}

/// Найти все нужные функции в загруженной библиотеке.
#[allow(clippy::too_many_lines)]
fn resolve(handle: *mut c_void) -> Result<Api, String> {
    #[cfg(windows)]
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void {
        unsafe { loader::GetProcAddress(handle, name as *const u8) }
    }

    #[cfg(not(windows))]
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void {
        extern "C" {
            fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        }
        unsafe { dlsym(handle, name) }
    }

    macro_rules! sym {
        ($name:literal, $t:ty) => {{
            let c = CString::new($name).map_err(|_| "неверное имя функции".to_string())?;
            let p = dlsym(handle, c.as_ptr());
            if p.is_null() {
                return Err(format!("в библиотеке нет {}", $name));
            }
            unsafe { std::mem::transmute::<*mut c_void, $t>(p) }
        }};
    }

    Ok(Api {
        open_v2: sym!(
            "sqlite3_open_v2",
            unsafe extern "C" fn(*const c_char, *mut Handle, c_int, *const c_char) -> c_int
        ),
        close_v2: sym!("sqlite3_close_v2", unsafe extern "C" fn(Handle) -> c_int),
        errmsg: sym!(
            "sqlite3_errmsg",
            unsafe extern "C" fn(Handle) -> *const c_char
        ),
        exec: sym!(
            "sqlite3_exec",
            unsafe extern "C" fn(
                Handle,
                *const c_char,
                *mut c_void,
                *mut c_void,
                *mut *mut c_char,
            ) -> c_int
        ),
        prepare_v2: sym!(
            "sqlite3_prepare_v2",
            unsafe extern "C" fn(
                Handle,
                *const c_char,
                c_int,
                *mut Handle,
                *mut *const c_char,
            ) -> c_int
        ),
        step: sym!("sqlite3_step", unsafe extern "C" fn(Handle) -> c_int),
        finalize: sym!("sqlite3_finalize", unsafe extern "C" fn(Handle) -> c_int),
        reset: sym!("sqlite3_reset", unsafe extern "C" fn(Handle) -> c_int),
        bind_text: sym!(
            "sqlite3_bind_text",
            unsafe extern "C" fn(Handle, c_int, *const c_char, c_int, *mut c_void) -> c_int
        ),
        bind_int64: sym!(
            "sqlite3_bind_int64",
            unsafe extern "C" fn(Handle, c_int, i64) -> c_int
        ),
        bind_double: sym!(
            "sqlite3_bind_double",
            unsafe extern "C" fn(Handle, c_int, c_double) -> c_int
        ),
        bind_null: sym!(
            "sqlite3_bind_null",
            unsafe extern "C" fn(Handle, c_int) -> c_int
        ),
        column_count: sym!(
            "sqlite3_column_count",
            unsafe extern "C" fn(Handle) -> c_int
        ),
        column_type: sym!(
            "sqlite3_column_type",
            unsafe extern "C" fn(Handle, c_int) -> c_int
        ),
        column_text: sym!(
            "sqlite3_column_text",
            unsafe extern "C" fn(Handle, c_int) -> *const c_char
        ),
        column_int64: sym!(
            "sqlite3_column_int64",
            unsafe extern "C" fn(Handle, c_int) -> i64
        ),
        column_double: sym!(
            "sqlite3_column_double",
            unsafe extern "C" fn(Handle, c_int) -> c_double
        ),
        libversion: sym!(
            "sqlite3_libversion",
            unsafe extern "C" fn() -> *const c_char
        ),
        last_insert_rowid: sym!(
            "sqlite3_last_insert_rowid",
            unsafe extern "C" fn(Handle) -> i64
        ),
        busy_timeout: sym!(
            "sqlite3_busy_timeout",
            unsafe extern "C" fn(Handle, c_int) -> c_int
        ),
        free: sym!("sqlite3_free", unsafe extern "C" fn(*mut c_void)),
    })
}

// ─────────────────────────────── соединение ───────────────────────────────

/// Соединение с файлом базы.
pub struct Conn {
    handle: Handle,
    api: &'static Api,
}

impl Conn {
    /// Открыть (или создать) файл базы.
    pub fn open(path: &Path) -> Result<Conn, String> {
        let api = api()?;
        let name = path.to_string_lossy().into_owned();
        let c = CString::new(name.clone()).map_err(|_| "путь содержит нули".to_string())?;
        let mut handle: Handle = std::ptr::null_mut();
        let rc = unsafe {
            (api.open_v2)(
                c.as_ptr(),
                &mut handle,
                SQLITE_OPEN_READWRITE
                    | SQLITE_OPEN_CREATE
                    | SQLITE_OPEN_FULLMUTEX
                    | SQLITE_OPEN_URI,
                std::ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            let msg = if handle.is_null() {
                format!("не удалось открыть {}", name)
            } else {
                unsafe { cstr((api.errmsg)(handle)) }
            };
            if !handle.is_null() {
                unsafe { (api.close_v2)(handle) };
            }
            return Err(msg);
        }
        // Ждать, если файл занят другой копией программы.
        unsafe { (api.busy_timeout)(handle, 5000) };
        Ok(Conn { handle, api })
    }

    /// Открыть существующую базу только для чтения.
    pub fn open_read_only(path: &Path) -> Result<Conn, String> {
        let api = api()?;
        let name = path.to_string_lossy().into_owned();
        let c = CString::new(name.clone()).map_err(|_| "путь содержит нули".to_string())?;
        let mut handle: Handle = std::ptr::null_mut();
        let rc = unsafe {
            (api.open_v2)(
                c.as_ptr(),
                &mut handle,
                SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI,
                std::ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            let msg = if handle.is_null() {
                format!("не удалось открыть {} только для чтения", name)
            } else {
                unsafe { cstr((api.errmsg)(handle)) }
            };
            if !handle.is_null() {
                unsafe { (api.close_v2)(handle) };
            }
            return Err(msg);
        }
        unsafe { (api.busy_timeout)(handle, 5000) };
        Ok(Conn { handle, api })
    }

    /// Подключить базу по пути только для чтения. Имя схемы должно быть
    /// статическим идентификатором, а путь передаётся параметром SQL.
    pub fn attach_read_only(&self, path: &Path, schema: &str) -> Result<(), String> {
        if schema.is_empty()
            || !schema
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err("недопустимое имя подключаемой базы".into());
        }
        let uri = read_only_file_uri(path)?;
        self.query(
            &format!("attach database ? as {}", schema),
            &[Value::Text(uri)],
        )?;
        Ok(())
    }

    /// Открыть базу в памяти — только для тестов.
    #[cfg(test)]
    pub fn open_memory() -> Result<Conn, String> {
        let api = api()?;
        let c = CString::new(":memory:").unwrap();
        let mut handle: Handle = std::ptr::null_mut();
        let rc = unsafe {
            (api.open_v2)(
                c.as_ptr(),
                &mut handle,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                std::ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            return Err("не удалось открыть базу в памяти".to_string());
        }
        Ok(Conn { handle, api })
    }

    /// Сообщение об последней ошибке.
    pub fn last_error(&self) -> String {
        unsafe { cstr((self.api.errmsg)(self.handle)) }
    }

    /// Выполнить SQL без результата. Может содержать несколько запросов.
    pub fn exec(&self, sql: &str) -> Result<(), String> {
        let c = CString::new(sql).map_err(|_| "в SQL есть нулевой байт".to_string())?;
        let mut err: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            (self.api.exec)(
                self.handle,
                c.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut err,
            )
        };
        if rc != SQLITE_OK {
            let msg = if err.is_null() {
                self.last_error()
            } else {
                unsafe {
                    let m = cstr(err);
                    (self.api.free)(err as *mut c_void);
                    m
                }
            };
            return Err(msg);
        }
        Ok(())
    }

    /// Выполнить запрос и вернуть все строки.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Vec<Value>>, String> {
        let mut stmt = self.prepare(sql)?;
        stmt.bind_all(params)?;
        stmt.rows()
    }

    /// Первое значение первого столбца — для `SELECT count(*) …`.
    pub fn scalar(&self, sql: &str, params: &[Value]) -> Result<Value, String> {
        let rows = self.query(sql, params)?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|r| r.into_iter().next())
            .unwrap_or(Value::Null))
    }

    /// Подготовить запрос для пошагового выполнения.
    pub fn prepare(&self, sql: &str) -> Result<Stmt<'_>, String> {
        let c = CString::new(sql).map_err(|_| "в SQL есть нулевой байт".to_string())?;
        let mut handle: Handle = std::ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.handle,
                c.as_ptr(),
                -1,
                &mut handle,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || handle.is_null() {
            return Err(self.last_error());
        }
        Ok(Stmt {
            handle,
            api: self.api,
            _marker: std::marker::PhantomData,
        })
    }

    /// Число строк, изменённых последним запросом.
    /// Идентификатор последней вставленной строки.
    pub fn last_insert_id(&self) -> i64 {
        unsafe { (self.api.last_insert_rowid)(self.handle) }
    }

    /// Начать транзакцию.
    pub fn begin(&self) -> Result<(), String> {
        self.exec("BEGIN IMMEDIATE")
    }

    /// Закрыть транзакцию с сохранением.
    pub fn commit(&self) -> Result<(), String> {
        self.exec("COMMIT")
    }

    /// Откатить транзакцию.
    pub fn rollback(&self) -> Result<(), String> {
        let _ = self.exec("ROLLBACK");
        Ok(())
    }
}

fn read_only_file_uri(path: &Path) -> Result<String, String> {
    let path = path
        .canonicalize()
        .map_err(|error| format!("не удалось открыть путь {}: {}", path.display(), error))?;
    let path = path.to_string_lossy().replace('\\', "/");
    let uri_path = if path.starts_with('/') {
        format!("file://{}", path)
    } else {
        format!("file:///{}", path)
    };
    let mut encoded = String::with_capacity(uri_path.len());
    for byte in uri_path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{:02X}", byte));
        }
    }
    Ok(format!("{}?mode=ro", encoded))
}

impl Drop for Conn {
    fn drop(&mut self) {
        unsafe { (self.api.close_v2)(self.handle) };
    }
}

// ─────────────────────────────── запрос ───────────────────────────────

/// Подготовленный запрос.
pub struct Stmt<'a> {
    handle: Handle,
    api: &'static Api,
    /// Связь с соединением: запрос нельзя использовать после его закрытия.
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> Stmt<'a> {
    /// Связать один параметр.
    pub fn bind(&mut self, index: usize, value: &Value) -> Result<(), String> {
        let idx = index as c_int;
        let rc = unsafe {
            match value {
                Value::Null => (self.api.bind_null)(self.handle, idx),
                Value::Int(v) => (self.api.bind_int64)(self.handle, idx, *v),
                Value::Real(v) => (self.api.bind_double)(self.handle, idx, *v),
                Value::Text(v) => {
                    // SQLITE_TRANSIENT: SQLite сам копирует строку, поэтому
                    // её lifetime не связан с подготовленным запросом.
                    let transient: *mut c_void = usize::MAX as *mut c_void;
                    let c = CString::new(v.as_str())
                        .map_err(|_| "значение содержит нулевой байт".to_string())?;
                    (self.api.bind_text)(self.handle, idx, c.as_ptr(), -1, transient)
                }
            }
        };
        if rc != SQLITE_OK {
            return Err(self.err());
        }
        Ok(())
    }

    /// Связать все параметры по порядку.
    pub fn bind_all(&mut self, params: &[Value]) -> Result<(), String> {
        for (i, p) in params.iter().enumerate() {
            self.bind(i + 1, p)?;
        }
        Ok(())
    }

    /// Выполнить запрос и собрать все строки.
    pub fn rows(&mut self) -> Result<Vec<Vec<Value>>, String> {
        let mut out = Vec::new();
        loop {
            let rc = unsafe { (self.api.step)(self.handle) };
            match rc {
                SQLITE_ROW => out.push(self.row()),
                SQLITE_DONE => break,
                _ => {
                    let e = self.err();
                    unsafe { (self.api.reset)(self.handle) };
                    return Err(e);
                }
            }
        }
        unsafe { (self.api.reset)(self.handle) };
        Ok(out)
    }

    /// Значения текущей строки.
    fn row(&self) -> Vec<Value> {
        let n = unsafe { (self.api.column_count)(self.handle) };
        let mut out = Vec::with_capacity(n as usize);
        for i in 0..n {
            let t = unsafe { (self.api.column_type)(self.handle, i) };
            let v = unsafe {
                match t {
                    SQLITE_INTEGER => Value::Int((self.api.column_int64)(self.handle, i)),
                    SQLITE_FLOAT => Value::Real((self.api.column_double)(self.handle, i)),
                    SQLITE_TEXT => Value::Text(cstr((self.api.column_text)(self.handle, i))),
                    SQLITE_BLOB => Value::Text(cstr((self.api.column_text)(self.handle, i))),
                    SQLITE_NULL => Value::Null,
                    _ => Value::Null,
                }
            };
            out.push(v);
        }
        out
    }

    fn err(&self) -> String {
        unsafe { cstr((self.api.errmsg)(self.handle)) }
    }
}

impl<'a> Drop for Stmt<'a> {
    fn drop(&mut self) {
        unsafe { (self.api.finalize)(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn открытие_и_запрос() {
        let Ok(conn) = Conn::open_memory() else {
            // Без системной SQLite тест пропускается: проверять нечего.
            return;
        };
        conn.exec("create table t(a integer, b text)")
            .expect("создание таблицы");
        let mut st = conn
            .prepare("insert into t values (?, ?)")
            .expect("подготовка");
        st.bind_all(&[Value::Int(7), Value::Text("семь".into())])
            .expect("связывание");
        // Подготовленный запрос выполняется через rows(): он и вставляет,
        // и забирает строки — для INSERT строк нет, но шаг всё равно нужен.
        st.rows().expect("вставка");
        let rows = conn.query("select a, b from t", &[]).expect("выборка");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_i64(), Some(7));
        assert_eq!(rows[0][1].as_text(), "семь");
    }

    #[test]
    fn ошибка_сообщается() {
        let Ok(conn) = Conn::open_memory() else {
            return;
        };
        let e = conn.query("select * from нет_такой", &[]).unwrap_err();
        assert!(!e.is_empty(), "ошибка должна быть непустой");
    }

    #[test]
    fn транзакция_откатывается() {
        let Ok(conn) = Conn::open_memory() else {
            return;
        };
        conn.exec("create table t(a integer)").unwrap();
        conn.begin().unwrap();
        conn.exec("insert into t values (1)").unwrap();
        conn.rollback().unwrap();
        let n = conn.scalar("select count(*) from t", &[]).unwrap();
        assert_eq!(n.as_i64(), Some(0));
    }

    #[test]
    fn параметры_не_путаются() {
        let Ok(conn) = Conn::open_memory() else {
            return;
        };
        conn.exec("create table t(a text)").unwrap();
        for v in ["один", "два", "три"] {
            conn.query("insert into t values (?)", &[Value::Text(v.into())])
                .expect("вставка");
        }
        let rows = conn
            .query("select a from t order by a", &[])
            .expect("выборка");
        let got: Vec<String> = rows.into_iter().map(|r| r[0].as_text()).collect();
        assert_eq!(got, vec!["два", "один", "три"]);
    }
}
