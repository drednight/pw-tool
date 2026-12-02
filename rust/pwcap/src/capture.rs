//! Живой захват средствами самой Windows: raw-сокет + SIO_RCVALL.
//!
//! * не нужен Npcap/WinPcap и вообще никакой драйвер;
//! * нужны права администратора;
//! * видит IPv4-пакеты, проходящие через выбранный локальный адрес (входящие и исходящие);
//! * кадры приходят без Ethernet-заголовка (linktype RAW).
//!
//! Winsock вызывается напрямую через FFI (ws2_32), внешние crates не нужны.
use std::net::{IpAddr, UdpSocket};
use std::sync::atomic::AtomicBool;
/// Состояние правила брандмауэра: None — ещё не проверяли.
#[cfg(windows)]
static FIREWALL_STATE: std::sync::Mutex<Option<(std::time::Instant, Firewall)>> =
    std::sync::Mutex::new(None);

/// Последнее известное состояние правила.
#[cfg(windows)]
fn firewall_state() -> Firewall {
    match FIREWALL_STATE.lock() {
        Ok(g) => g.as_ref().map(|(_, st)| st.clone()).unwrap_or(Firewall::Unknown),
        Err(_) => Firewall::Unknown,
    }
}

/// Запомнить состояние правила.
#[cfg(windows)]
fn set_firewall_state(st: Firewall) {
    if let Ok(mut g) = FIREWALL_STATE.lock() {
        *g = Some((std::time::Instant::now(), st));
    }
}

/// Имя правила в брандмауэре Windows.
///
/// Имя одно и то же здесь и в командах, которые PWtool печатает для
/// ручного создания правила, — иначе правило создалось бы с другим
/// именем, и программа его не нашла бы.
pub const FIREWALL_RULE_NAME: &str = "PWtool live capture";

/// Состояние правила брандмауэра: без входящего правила raw-сокет видит
/// только исходящие кадры, и рукопожатие поймать нельзя.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Firewall {
    /// Ещё не проверяли: правило создастся при первом захвате.
    Unknown,
    /// Правило есть и разрешает входящие пакеты этой программе.
    Ready,
    /// Нет прав администратора: правило создать нельзя.
    NotAdmin,
    /// Не получилось: в сообщении — причина.
    Failed(String),
}

impl Firewall {
    /// Готово ли правило.
    pub fn ready(&self) -> bool {
        matches!(self, Firewall::Ready)
    }

    /// Короткая подпись для интерфейса.
    pub fn short(&self) -> &'static str {
        match self {
            Firewall::Unknown => "правило создастся при захвате",
            Firewall::Ready => "правило есть",
            Firewall::NotAdmin => "нужны права администратора",
            Firewall::Failed(_) => "правило не создано",
        }
    }

    /// Что сказать человеку и что сделать.
    pub fn hint(&self) -> String {
        match self {
            Firewall::Unknown => {
                "правило создаётся автоматически при первом захвате".to_string()
            }
            Firewall::Ready => "правило есть — входящие кадры доходят".to_string(),
            Firewall::NotAdmin => {
                "нет прав администратора: запустите PWtool от имени администратора".to_string()
            }
            Firewall::Failed(e) => format!("не удалось создать правило: {}", e),
        }
    }
}

/// Выставляется обработчиком Ctrl+C.
pub static STOP: AtomicBool = AtomicBool::new(false);

/// Адрес интерфейса, через который идёт трафик наружу (пакеты не отправляются).
pub fn default_route_ip() -> Option<[u8; 4]> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v) => Some(v.octets()),
        _ => None,
    }
}

#[cfg(windows)]
mod imp {
    use super::{Firewall, STOP};
    use std::os::raw::{c_char, c_int, c_void};
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::atomic::Ordering;

    #[repr(C)]
    struct SockAddrIn {
        family: u16,
        port: u16,
        addr: [u8; 4],
        zero: [u8; 8],
    }

    #[repr(C)]
    struct Hostent {
        h_name: *mut c_char,
        h_aliases: *mut *mut c_char,
        h_addrtype: i16,
        h_length: i16,
        h_addr_list: *mut *mut c_char,
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version: u16, data: *mut c_void) -> c_int;
        fn WSACleanup() -> c_int;
        fn WSAGetLastError() -> c_int;
        fn gethostname(name: *mut c_char, namelen: c_int) -> c_int;
        fn gethostbyname(name: *const c_char) -> *mut Hostent;
        fn socket(af: c_int, kind: c_int, proto: c_int) -> usize;
        fn bind(s: usize, name: *const SockAddrIn, namelen: c_int) -> c_int;
        fn setsockopt(s: usize, level: c_int, name: c_int, val: *const c_char, len: c_int)
            -> c_int;
        fn WSAIoctl(
            s: usize,
            code: u32,
            inbuf: *mut c_void,
            insz: u32,
            outbuf: *mut c_void,
            outsz: u32,
            bytes: *mut u32,
            overlapped: *mut c_void,
            completion: *mut c_void,
        ) -> c_int;
        fn recv(s: usize, buf: *mut c_char, len: c_int, flags: c_int) -> c_int;
        fn closesocket(s: usize) -> c_int;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        fn SetConsoleOutputCP(cp: u32) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }

    const AF_INET: c_int = 2;
    const SOCK_RAW: c_int = 3;
    const IPPROTO_IP: c_int = 0;
    const IP_HDRINCL: c_int = 2;
    const SOL_SOCKET: c_int = 0xffff;
    const SO_RCVTIMEO: c_int = 0x1006;
    const SIO_RCVALL: u32 = 0x9800_0001;

    const WSAETIMEDOUT: c_int = 10060;
    const WSAEMSGSIZE: c_int = 10040;
    const WSAEWOULDBLOCK: c_int = 10035;

    unsafe extern "system" fn ctrl_handler(_kind: u32) -> i32 {
        STOP.store(true, Ordering::SeqCst);
        1
    }

    /// UTF-8 в консоли и перехват Ctrl+C.
    pub fn init_console() {
        unsafe {
            SetConsoleOutputCP(65001);
            SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }
    }

    pub fn is_admin() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    /// Без входящего правила Windows Firewall raw-сокет видит только исходящие
    /// кадры (рукопожатие не ловится). Правило добавляется от имени
    /// администратора и привязано к текущему файлу программы: если exe
    /// переехал, правило пересоздаётся.
    ///
    /// Проверка идёт через PowerShell и занимает заметное время, поэтому
    /// результат запоминается: интерфейс спрашивает про правило на каждом
    /// кадре, а запускать PowerShell каждый раз нельзя.
    pub fn ensure_firewall_rule() -> bool {
        matches!(refresh_firewall_rule(), Firewall::Ready)
    }

    /// Состояние правила без запуска PowerShell: последнее известное.
    pub fn firewall_rule() -> Firewall {
        super::firewall_state()
    }

    /// Проверить (и создать) правило заново, не беря кэш.
    pub fn refresh_firewall_rule() -> Firewall {
        let st = firewall_rule_now();
        super::set_firewall_state(st.clone());
        st
    }

    /// Настоящая проверка: права, наличие правила, его привязка к exe.
    fn firewall_rule_now() -> Firewall {
        if !is_admin() {
            return Firewall::NotAdmin;
        }
        let exe = match std::env::current_exe() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => return Firewall::Failed(format!("не удалось узнать путь к программе: {}", e)),
        };
        let name = super::FIREWALL_RULE_NAME;
        // Один вызов PowerShell: и проверяем правило, и создаём, если его нет
        // или оно осталось от другой копии программы.
        //
        // Скрипт написан построчно (через `;`), потому что `-Command`
        // принимает одну строку. Кавычки внутри скрипта — одинарные:
        // подстановка путей в двойных кавычках PowerShell испортила бы
        // обратные слэши.
        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             $n='{name}'; $e='{exe}'; \
             $r = Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | \
             Select-Object -First 1; \
             if ($r) {{ \
             $p = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r | \
             Select-Object -First 1 -ExpandProperty Program; \
             if ($p -and ($p -ne $e)) {{ \
             Remove-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue; $r = $null }} \
             elseif (($r.Enabled -eq 'False') -or ($r.Action -ne 'Allow')) {{ \
             Set-NetFirewallRule -DisplayName $n -Enabled True -Action Allow | Out-Null }} }}; \
             if (-not $r) {{ \
             New-NetFirewallRule -DisplayName $n -Direction Inbound -Action Allow \
             -Program $e -Enabled True -Profile Any | Out-Null }}; \
             if (Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue) {{ 'PWTOOL_OK' }} \
             else {{ 'PWTOOL_NO' }}",
            name = name,
            exe = exe.replace('\'', "''")
        );
        match run_powershell(&ps) {
            Ok(out) if out.contains("PWTOOL_OK") => Firewall::Ready,
            Ok(out) => Firewall::Failed(format!(
                "правило «{}» не появилось (PowerShell: {})",
                name,
                out.trim()
            )),
            Err(e) => Firewall::Failed(e),
        }
    }

    /// Выполнить команду PowerShell и вернуть её вывод.
    fn run_powershell(cmd: &str) -> Result<String, String> {
        let mut p = Command::new("powershell.exe");
        // GUI-приложение не должно отдавать консоль дочернему powershell.
        p.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        p.args(["-NoProfile", "-NonInteractive", "-Command", cmd]);
        let out = p
            .output()
            .map_err(|e| format!("не удалось запустить PowerShell: {}", e))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                format!("PowerShell вернул код {}", out.status.code().unwrap_or(-1))
            } else {
                err
            });
        }
        Ok(text)
    }

    /// Все локальные IPv4-адреса (для `SIO_RCVALL` нужен конкретный адрес, НЕ 0.0.0.0).
    pub fn local_ipv4s() -> Vec<[u8; 4]> {
        let mut out = Vec::new();
        unsafe {
            let mut wsa = [0u8; 512];
            WSAStartup(0x0202, wsa.as_mut_ptr() as *mut c_void);
            let mut name = [0i8; 256];
            if gethostname(name.as_mut_ptr(), 256) != 0 {
                WSACleanup();
                return out;
            }
            let h = gethostbyname(name.as_ptr());
            if !h.is_null() && !(*h).h_addr_list.is_null() && (*h).h_length == 4 {
                let mut p = (*h).h_addr_list;
                while !(*p).is_null() {
                    let a = *p;
                    out.push([*a as u8, *a.add(1) as u8, *a.add(2) as u8, *a.add(3) as u8]);
                    p = p.add(1);
                }
            }
            WSACleanup();
        }
        if out.is_empty() {
            if let Some(ip) = super::default_route_ip() {
                out.push(ip);
            }
        }
        out
    }

    pub struct RawCapture {
        sock: usize,
    }

    fn rcvall(sock: usize, on: u32) -> c_int {
        let mut inp: u32 = on;
        let mut got: u32 = 0;
        unsafe {
            WSAIoctl(
                sock,
                SIO_RCVALL,
                &mut inp as *mut u32 as *mut c_void,
                4,
                std::ptr::null_mut(),
                0,
                &mut got as *mut u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        }
    }

    impl RawCapture {
        pub fn open(ip: [u8; 4]) -> Result<RawCapture, String> {
            if !is_admin() {
                return Err(
                    "нужны права администратора (запустите консоль «От имени администратора»)"
                        .to_string(),
                );
            }
            // Правило создаётся один раз перед открытием сокетов
            // (refresh_firewall_rule). Здесь смотрим только кэш, чтобы
            // не запускать PowerShell на каждый адаптер.
            let _ = firewall_rule();
            unsafe {
                let mut wsa = [0u8; 512]; // с запасом под WSADATA
                let r = WSAStartup(0x0202, wsa.as_mut_ptr() as *mut c_void);
                if r != 0 {
                    return Err(format!("WSAStartup: код {}", r));
                }
                let s = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
                if s == usize::MAX {
                    let e = WSAGetLastError();
                    WSACleanup();
                    return Err(format!("socket: код {}", e));
                }
                let addr = SockAddrIn {
                    family: AF_INET as u16,
                    port: 0,
                    addr: ip,
                    zero: [0u8; 8],
                };
                if bind(
                    s,
                    &addr as *const SockAddrIn,
                    std::mem::size_of::<SockAddrIn>() as c_int,
                ) != 0
                {
                    let e = WSAGetLastError();
                    closesocket(s);
                    WSACleanup();
                    return Err(format!("bind: код {}", e));
                }
                let one: c_int = 1;
                setsockopt(
                    s,
                    IPPROTO_IP,
                    IP_HDRINCL,
                    &one as *const c_int as *const c_char,
                    4,
                );
                let to: u32 = 500; // мс: recv просыпается, чтобы проверить Ctrl+C
                setsockopt(
                    s,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    &to as *const u32 as *const c_char,
                    4,
                );
                if rcvall(s, 1) != 0 {
                    let e = WSAGetLastError();
                    closesocket(s);
                    WSACleanup();
                    return Err(format!("WSAIoctl(SIO_RCVALL): код {}", e));
                }
                Ok(RawCapture { sock: s })
            }
        }

        /// Принять один IP-пакет. Ok(None) - таймаут (проверьте STOP и вызовите снова).
        pub fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
            unsafe {
                let n = recv(
                    self.sock,
                    buf.as_mut_ptr() as *mut c_char,
                    buf.len() as c_int,
                    0,
                );
                if n > 0 {
                    return Ok(Some(n as usize));
                }
                if n == 0 {
                    return Ok(None);
                }
                let e = WSAGetLastError();
                if e == WSAETIMEDOUT || e == WSAEWOULDBLOCK {
                    return Ok(None);
                }
                if e == WSAEMSGSIZE {
                    // пакет больше буфера: часть пришла, не падаем
                    return Ok(Some(buf.len()));
                }
                Err(format!("recv: код {}", e))
            }
        }
    }

    impl Drop for RawCapture {
        fn drop(&mut self) {
            rcvall(self.sock, 0);
            unsafe {
                closesocket(self.sock);
                WSACleanup();
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn init_console() {}

    pub fn is_admin() -> bool {
        false
    }

    pub fn ensure_firewall_rule() -> bool {
        true
    }

    pub fn firewall_rule() -> super::Firewall {
        super::Firewall::Ready
    }

    pub fn refresh_firewall_rule() -> super::Firewall {
        super::Firewall::Ready
    }

    pub fn local_ipv4s() -> Vec<[u8; 4]> {
        Vec::new()
    }
    pub struct RawCapture;

    impl RawCapture {
        pub fn open(_ip: [u8; 4]) -> Result<RawCapture, String> {
            Err(
                "живой захват через SIO_RCVALL работает только в Windows; используйте режим pcap"
                    .to_string(),
            )
        }

        pub fn recv(&mut self, _buf: &mut [u8]) -> Result<Option<usize>, String> {
            Ok(None)
        }
    }
}

pub use imp::{
    ensure_firewall_rule, firewall_rule, init_console, is_admin, local_ipv4s,
    refresh_firewall_rule, RawCapture,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ready_counts_as_working() {
        assert!(Firewall::Ready.ready());
        assert!(!Firewall::Unknown.ready());
        assert!(!Firewall::NotAdmin.ready());
        assert!(!Firewall::Failed("нет прав".into()).ready());
    }

    #[test]
    fn hint_explains_cause_and_action() {
        // Сообщение должно говорить, что делать, а не просто «нет».
        let not_admin = Firewall::NotAdmin.hint();
        assert!(not_admin.contains("администратор"), "{}", not_admin);

        let failed = Firewall::Failed("PowerShell не найден".into()).hint();
        assert!(failed.contains("PowerShell не найден"), "{}", failed);

        // Готовое правило — тоже с пояснением, что входящие кадры доходят.
        assert!(Firewall::Ready.hint().contains("входящие"));
        assert!(Firewall::Unknown.hint().contains("захват"));
    }

    #[test]
    fn short_labels_are_distinct() {
        let labels = [
            Firewall::Unknown.short(),
            Firewall::Ready.short(),
            Firewall::NotAdmin.short(),
            Firewall::Failed(String::new()).short(),
        ];
        for (i, a) in labels.iter().enumerate() {
            for b in labels.iter().skip(i + 1) {
                assert_ne!(a, b, "подписи состояний должны различаться: {} / {}", a, b);
            }
        }
    }
}
