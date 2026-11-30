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
#[cfg(windows)]
use std::sync::Once;

#[cfg(windows)]
static FIREWALL_ONCE: Once = Once::new();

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
    use super::STOP;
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
    /// кадры (рукопожатие не ловится). Правило добавляется один раз, от имени
    /// администратора; повторные запуски ничего не меняют.
    pub fn ensure_firewall_rule() -> bool {
        let mut ok = false;
        super::FIREWALL_ONCE.call_once(|| {
            if !is_admin() {
                return;
            }
            let exe = match std::env::current_exe() {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(_) => return,
            };
            let name = "PWtool live capture";
            let run = |cmd: &str| {
                let mut p = Command::new("powershell.exe");
                // GUI-приложение не должно отдавать консоль дочернему powershell.
                p.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
                p.args(["-NoProfile", "-NonInteractive", "-Command", cmd]);
                p.output().ok()
            };
            let check = format!(
                "(Get-NetFirewallRule -DisplayName '{}' -ErrorAction SilentlyContinue | Measure-Object).Count",
                name
            );
            if run(&check)
                .map_or(false, |o| String::from_utf8_lossy(&o.stdout).trim() != "0")
            {
                ok = true;
                return;
            }
            let add = format!(
                "New-NetFirewallRule -DisplayName '{}' -Direction Inbound -Action Allow -Program '{}' -Enabled True | Out-Null",
                name,
                exe.replace('\'', "''")
            );
            ok = run(&add).map_or(false, |o| o.status.success());
        });
        ok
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
            ensure_firewall_rule();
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
        false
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

pub use imp::{ensure_firewall_rule, init_console, is_admin, local_ipv4s, RawCapture};
