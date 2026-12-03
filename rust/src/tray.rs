// Иконка PWtool в системном трее (только Windows).
//
// Окно можно закрыть «в трей»: приложение остаётся в памяти, продолжает
// слушать и писать логи, а вернуть окно можно двойным кликом по иконке
// или через контекстное меню. Никаких новых зависимостей — windows-sys,
// который уже используется для raw-сокета и одного экземпляра приложения.

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread::{self, JoinHandle};

    use eframe::egui;
    use windows_sys::Win32::Foundation::{HWND, POINT};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_P,
    };
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
        NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, FindWindowExW, GetCursorPos, GetMessageW, GetWindowLongPtrW, LoadIconW,
        PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowLongPtrW,
        TrackPopupMenu, TranslateMessage, GWLP_USERDATA, HWND_MESSAGE, IDI_APPLICATION, MF_STRING,
        MSG, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_RBUTTONUP,
        WM_USER, WNDCLASSW,
    };

    const CLASS: &str = "PWtool_Tray_Icon_Window";
    const WM_TRAY: u32 = WM_USER + 17;
    const WM_EXIT: u32 = WM_APP + 17;
    const WM_RESTORE: u32 = WM_APP + 18;
    const HOTKEY_ID: i32 = 1;
    const ID_OPEN: usize = 1;
    const ID_EXIT: usize = 2;
    /// ID иконки в ресурсах exe: build.rs (winres) пишет её как `1 ICON "..."`.
    const ICON_RESOURCE_ID: usize = 1;

    struct State {
        restore: Arc<AtomicBool>,
        quit: Arc<AtomicBool>,
        /// 0 — не зарегистрирована, 1 — Ctrl+Alt+P, 2 — Ctrl+Shift+P.
        hotkey: Arc<AtomicU8>,
        ctx: Arc<Mutex<Option<egui::Context>>>,
    }

    impl State {
        fn wake(&self) {
            if let Ok(guard) = self.ctx.lock() {
                if let Some(ctx) = guard.as_ref() {
                    ctx.request_repaint();
                }
            }
        }
    }

    /// Иконка в трее. Поток со скрытым message-only окном живёт, пока живёт эта структура.
    pub struct Tray {
        hwnd: Arc<AtomicIsize>,
        state: Arc<State>,
        thread: Option<JoinHandle<()>>,
    }

    impl Tray {
        pub fn new() -> Self {
            let hwnd = Arc::new(AtomicIsize::new(0));
            let state = Arc::new(State {
                restore: Arc::new(AtomicBool::new(false)),
                quit: Arc::new(AtomicBool::new(false)),
                hotkey: Arc::new(AtomicU8::new(0)),
                ctx: Arc::new(Mutex::new(None)),
            });
            let (tx, rx) = mpsc::sync_channel(1);
            let h = hwnd.clone();
            let s = state.clone();
            let thread = thread::spawn(move || run(h, s, tx));
            // Дождаться, пока иконка действительно появится.
            let _ = rx.recv();
            Self {
                hwnd,
                state,
                thread: Some(thread),
            }
        }

        /// Связать иконку с egui, чтобы запрос «показать окно» сразу же
        /// вызвал перерисовку — в том числе когда окно скрыто в трее.
        pub fn set_context(&self, ctx: egui::Context) {
            if let Ok(mut guard) = self.state.ctx.lock() {
                *guard = Some(ctx);
            }
        }

        pub fn take_restore(&self) -> bool {
            self.state.restore.swap(false, Ordering::SeqCst)
        }

        pub fn quit_requested(&self) -> bool {
            self.state.quit.load(Ordering::SeqCst)
        }

        /// Комбинация, реально зарегистрированная в системе — для подсказки в GUI.
        pub fn hotkey_text(&self) -> &'static str {
            match self.state.hotkey.load(Ordering::SeqCst) {
                1 => "Ctrl+Alt+P",
                2 => "Ctrl+Shift+P",
                _ => "горячая клавиша недоступна",
            }
        }

        pub fn notify(&self, text: &str) {
            let hwnd = self.hwnd.load(Ordering::SeqCst) as HWND;
            if hwnd.is_null() {
                return;
            }
            unsafe {
                let mut data: NOTIFYICONDATAW = std::mem::zeroed();
                fill_head(&mut data, hwnd);
                data.uFlags |= NIF_INFO;
                copy_wide(&mut data.szInfo, text);
                copy_wide(&mut data.szInfoTitle, "PWtool");
                Shell_NotifyIconW(NIM_MODIFY, &data);
            }
        }

        /// Показать окно вручную (кнопка в настройках).
        pub fn request_restore(&self) {
            self.state.restore.store(true, Ordering::SeqCst);
            self.state.wake();
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            let hwnd = self.hwnd.load(Ordering::SeqCst) as HWND;
            if !hwnd.is_null() {
                unsafe {
                    PostMessageW(hwnd, WM_EXIT, 0, 0);
                }
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// Попросить уже запущенный PWtool показать окно. Повторный запуск
    /// pwtool.exe работает даже если значок в трее спрятан Windows 11.
    pub fn request_restore_external() {
        unsafe {
            let class: Vec<u16> = CLASS.encode_utf16().chain(std::iter::once(0)).collect();
            let hwnd = FindWindowExW(
                HWND_MESSAGE,
                std::ptr::null_mut(),
                class.as_ptr(),
                std::ptr::null(),
            );
            if !hwnd.is_null() {
                PostMessageW(hwnd, WM_RESTORE, 0, 0);
            }
        }
    }

    fn fill_head(data: &mut NOTIFYICONDATAW, hwnd: HWND) {
        data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = hwnd;
        data.uID = 1;
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = WM_TRAY;
    }

    fn copy_wide(dst: &mut [u16], text: &str) {
        for (d, c) in dst.iter_mut().zip(text.encode_utf16()) {
            *d = c;
        }
    }

    unsafe fn show_menu(hwnd: HWND) {
        let mut pos: POINT = std::mem::zeroed();
        GetCursorPos(&mut pos);
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let open: Vec<u16> = "Открыть PWtool\0".encode_utf16().collect();
        let exit: Vec<u16> = "Выйти\0".encode_utf16().collect();
        AppendMenuW(menu, MF_STRING, ID_OPEN, open.as_ptr());
        AppendMenuW(menu, MF_STRING, ID_EXIT, exit.as_ptr());
        // Меню закроется по клику, только если окно-владелец на переднем плане.
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON,
            pos.x,
            pos.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        DestroyMenu(menu);
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const State;
        if msg == WM_TRAY && !state.is_null() {
            let state = &*state;
            match lparam as u32 {
                WM_LBUTTONDBLCLK => {
                    state.restore.store(true, Ordering::SeqCst);
                    state.wake();
                }
                WM_RBUTTONUP => show_menu(hwnd),
                _ => {}
            }
            return 0;
        }
        if msg == WM_COMMAND && !state.is_null() {
            let state = &*state;
            match wparam & 0xffff {
                ID_OPEN => {
                    state.restore.store(true, Ordering::SeqCst);
                    state.wake();
                }
                ID_EXIT => {
                    state.quit.store(true, Ordering::SeqCst);
                    state.wake();
                }
                _ => {}
            }
            return 0;
        }
        if msg == WM_HOTKEY || msg == WM_RESTORE {
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const State;
            if !state.is_null() {
                let state = &*state;
                state.restore.store(true, Ordering::SeqCst);
                state.wake();
            }
            return 0;
        }
        if msg == WM_EXIT {
            PostQuitMessage(0);
            return 0;
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    fn run(hwnd_out: Arc<AtomicIsize>, state: Arc<State>, ready: mpsc::SyncSender<()>) {
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let class: Vec<u16> = CLASS.encode_utf16().chain(std::iter::once(0)).collect();
            let wc: WNDCLASSW = std::mem::zeroed();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: instance,
                lpszClassName: class.as_ptr(),
                ..wc
            };
            RegisterClassW(&wc);

            let ptr: *const State = Arc::as_ptr(&state);
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            hwnd_out.store(hwnd as isize, Ordering::SeqCst);
            if !hwnd.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
                // Горячая клавиша — надёжный путь к окну, когда Windows 11
                // спрятала значок за «^». Если комбинация занята, пробуем запасную.
                if RegisterHotKey(
                    hwnd,
                    HOTKEY_ID,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    VK_P as u32,
                ) != 0
                {
                    state.hotkey.store(1, Ordering::SeqCst);
                } else if RegisterHotKey(
                    hwnd,
                    HOTKEY_ID,
                    MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT,
                    VK_P as u32,
                ) != 0
                {
                    state.hotkey.store(2, Ordering::SeqCst);
                }
                let mut data: NOTIFYICONDATAW = std::mem::zeroed();
                fill_head(&mut data, hwnd);
                // Своя иконка из ресурса exe (assets\pwtool.ico), а не
                // стандартная «программа» Windows. Если ресурса нет —
                // честно откатываемся на системную.
                let mut icon = LoadIconW(instance, ICON_RESOURCE_ID as *const u16);
                if icon.is_null() {
                    icon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
                }
                data.hIcon = icon;
                let tip = match state.hotkey.load(Ordering::SeqCst) {
                    1 => "PWtool — Ctrl+Alt+P открывает окно\0",
                    2 => "PWtool — Ctrl+Shift+P открывает окно\0",
                    _ => "PWtool — двойной клик открывает окно\0",
                };
                copy_wide(&mut data.szTip, tip);
                Shell_NotifyIconW(NIM_ADD, &data);
            }
            let _ = ready.send(());

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if !hwnd.is_null() {
                UnregisterHotKey(hwnd, HOTKEY_ID);
                let mut data: NOTIFYICONDATAW = std::mem::zeroed();
                fill_head(&mut data, hwnd);
                Shell_NotifyIconW(NIM_DELETE, &data);
                DestroyWindow(hwnd);
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{request_restore_external, Tray};

#[cfg(not(windows))]
pub struct Tray;

#[cfg(not(windows))]
impl Tray {
    pub fn new() -> Self {
        Self
    }
    pub fn set_context(&self, _ctx: eframe::egui::Context) {}
    pub fn take_restore(&self) -> bool {
        false
    }
    pub fn quit_requested(&self) -> bool {
        false
    }
    pub fn hotkey_text(&self) -> &'static str {
        "горячая клавиша недоступна"
    }
    pub fn notify(&self, _text: &str) {}
    pub fn request_restore(&self) {}
}

/// На других платформах трея нет — восстанавливать окно нечем.
///
/// Вызывается функция только из Windows-ветки, поэтому в сборке не под
/// Windows она «мёртвая»: без этого допуска компилятор ругается.
#[cfg(not(windows))]
#[allow(dead_code)]
pub fn request_restore_external() {}
