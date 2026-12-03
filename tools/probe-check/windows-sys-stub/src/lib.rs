//! Заглушка `windows-sys` для проверки типов без доступа к crates.io.
//!
//! Сигнатуры взяты из сгенерированных привязок windows-rs 0.61.x
//! (тег 0.61.0, commit 5888c8c472ab9b35c3159c2912bb045dc3020a82):
//!   crates/libs/sys/src/Windows/Win32/System/ProcessStatus/mod.rs
//!   crates/libs/sys/src/Windows/Win32/System/Diagnostics/ToolHelp/mod.rs
//!   crates/libs/sys/src/Windows/Win32/Foundation/mod.rs
//!
//! Объявления extern "system" — ровно такие, какие выдаёт настоящий
//! `windows_targets::link!`, только без привязки к DLL: на Linux такая
//! сборка не линкуется, но типы проверяются полностью.
//!
//! `Default` для структур ToolHelp сделан вручную через `mem::zeroed()` —
//! именно так их выдаёт настоящий крейт (массивы `[u16; 260]` не умеют
//! `derive(Default)`).

#![allow(non_snake_case, non_camel_case_types, dead_code)]

pub type BOOL = i32;
pub type BOOLEAN = u8;
pub type DWORD = u32;
pub type HANDLE = *mut core::ffi::c_void;
pub type HMODULE = *mut core::ffi::c_void;
pub type HWND = *mut core::ffi::c_void;
pub type NTSTATUS = i32;
pub type PVOID = *mut core::ffi::c_void;
pub type PWSTR = *mut u16;
pub type PCWSTR = *const u16;
pub type PCSTR = *const u8;
pub type LPWSTR = *mut u16;
pub type LPCWSTR = *const u16;
pub type LPSTR = *mut u8;
pub type LPCSTR = *const u8;
pub type CHAR = i8;
pub type WORD = u16;
pub type UINT = u32;
pub type LONG = i32;
pub type ULONG = u32;
pub type LPARAM = isize;
pub type WPARAM = usize;
pub type HRESULT = i32;
pub type LRESULT = isize;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
pub const ERROR_SUCCESS: DWORD = 0;
pub const ERROR_MOD_NOT_FOUND: DWORD = 126;
pub const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
pub const INVALID_FILE_SIZE: DWORD = 0xFFFF_FFFF;

pub mod Win32 {
    pub mod Foundation {
        pub use super::super::{
            BOOL, BOOLEAN, CHAR, DWORD, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM,
            LPCSTR, LPCWSTR, LPSTR, LPWSTR, LRESULT, NTSTATUS, PCSTR, PCWSTR, PVOID, PWSTR, UINT,
            ULONG, WORD, WPARAM,
        };

        extern "system" {
            pub fn CloseHandle(hobject: HANDLE) -> BOOL;
            pub fn GetLastError() -> WIN32_ERROR;
            pub fn GetCurrentProcess() -> HANDLE;
            pub fn SetLastError(dwerrcode: WIN32_ERROR);
            pub fn FormatMessageW(
                dwflags: DWORD,
                lpsource: *const core::ffi::c_void,
                dwmessageid: DWORD,
                dwlanguageid: DWORD,
                lpbuffer: PWSTR,
                nsize: DWORD,
                arguments: *const core::ffi::c_void,
            ) -> DWORD;
        }

        pub type WIN32_ERROR = DWORD;

        pub const ERROR_ALREADY_EXISTS: DWORD = 183;

        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        pub struct POINT {
            pub x: i32,
            pub y: i32,
        }

        pub const FORMAT_MESSAGE_ALLOCATE_BUFFER: DWORD = 0x0000_0100;
        pub const FORMAT_MESSAGE_FROM_SYSTEM: DWORD = 0x0000_1000;
        pub const FORMAT_MESSAGE_IGNORE_INSERTS: DWORD = 0x0000_0200;

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct FILETIME {
            pub dwLowDateTime: DWORD,
            pub dwHighDateTime: DWORD,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct SYSTEMTIME {
            pub wYear: WORD,
            pub wMonth: WORD,
            pub wDayOfWeek: WORD,
            pub wDay: WORD,
            pub wHour: WORD,
            pub wMinute: WORD,
            pub wSecond: WORD,
            pub wMilliseconds: WORD,
        }
    }

    pub mod System {
        pub mod Diagnostics {
            pub mod Debug {
                use super::super::super::Foundation::{BOOL, DWORD, HANDLE};

                pub type SIZE_T = usize;

                extern "system" {
                    pub fn ReadProcessMemory(
                        hprocess: HANDLE,
                        lpbaseaddress: *const core::ffi::c_void,
                        lpbuffer: *mut core::ffi::c_void,
                        nsize: SIZE_T,
                        lpnumberofbytesread: *mut SIZE_T,
                    ) -> BOOL;
                    pub fn WriteProcessMemory(
                        hprocess: HANDLE,
                        lpbaseaddress: *mut core::ffi::c_void,
                        lpbuffer: *const core::ffi::c_void,
                        nsize: SIZE_T,
                        lpnumberofbyteswritten: *mut SIZE_T,
                    ) -> BOOL;
                }

                pub const DEBUG_PROCESS: DWORD = 0x0000_0001;
            }

            pub mod ToolHelp {
                use super::super::super::Foundation::{BOOL, DWORD, HANDLE, HMODULE};

                extern "system" {
                    pub fn CreateToolhelp32Snapshot(dwflags: DWORD, th32processid: DWORD) -> HANDLE;
                    pub fn Process32FirstW(hsnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
                    pub fn Process32NextW(hsnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
                    pub fn Module32FirstW(hsnapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
                    pub fn Module32NextW(hsnapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
                    pub fn Heap32First(lphheap: *const HEAPENTRY32) -> BOOL;
                    pub fn Heap32Next(lphheap: *const HEAPENTRY32) -> BOOL;
                }

                #[repr(C)]
                #[derive(Clone, Copy)]
                pub struct PROCESSENTRY32W {
                    pub dwSize: DWORD,
                    pub cntUsage: DWORD,
                    pub th32ProcessID: DWORD,
                    pub th32DefaultHeapID: usize,
                    pub th32ModuleID: DWORD,
                    pub cntThreads: DWORD,
                    pub th32ParentProcessID: DWORD,
                    pub pcPriClassBase: i32,
                    pub dwFlags: DWORD,
                    pub szExeFile: [u16; 260],
                }

                #[repr(C)]
                #[derive(Clone, Copy)]
                pub struct MODULEENTRY32W {
                    pub dwSize: DWORD,
                    pub th32ModuleID: DWORD,
                    pub th32ProcessID: DWORD,
                    pub GlblcntUsage: DWORD,
                    pub ProccntUsage: DWORD,
                    pub modBaseAddr: *mut u8,
                    pub modBaseSize: DWORD,
                    pub hModule: HMODULE,
                    pub szModule: [u16; 256],
                    pub szExePath: [u16; 260],
                }

                #[repr(C)]
                #[derive(Clone, Copy)]
                pub struct HEAPENTRY32 {
                    pub dwSize: DWORD,
                    pub th32ProcessID: DWORD,
                    pub th32HeapID: usize,
                    pub dwFlags: DWORD,
                }

                // Настоящий крейт выдаёт `Default` вручную: массивы большого
                // размера не умеют `derive(Default)`.
                impl Default for PROCESSENTRY32W {
                    fn default() -> Self {
                        unsafe { core::mem::zeroed() }
                    }
                }

                impl Default for MODULEENTRY32W {
                    fn default() -> Self {
                        unsafe { core::mem::zeroed() }
                    }
                }

                pub const TH32CS_SNAPHEAPLIST: DWORD = 0x0000_0001;
                pub const TH32CS_SNAPPROCESS: DWORD = 0x0000_0002;
                pub const TH32CS_SNAPTHREAD: DWORD = 0x0000_0004;
                pub const TH32CS_SNAPMODULE: DWORD = 0x0000_0008;
                pub const TH32CS_SNAPMODULE32: DWORD = 0x0000_0010;
                pub const TH32CS_SNAPALL: DWORD = 0x0000_000F;
            }
        }

        pub mod ProcessStatus {
            use super::super::Foundation::{BOOL, HANDLE, HMODULE, PWSTR};

            extern "system" {
                pub fn EnumProcessModulesEx(
                    hprocess: HANDLE,
                    lphmodule: *mut HMODULE,
                    cb: u32,
                    lpcbneeded: *mut u32,
                    dwfilterflag: ENUM_PROCESS_MODULES_EX_FLAGS,
                ) -> BOOL;
                pub fn GetModuleFileNameExW(
                    hprocess: HANDLE,
                    hmodule: HMODULE,
                    lpfilename: PWSTR,
                    nsize: u32,
                ) -> u32;
                pub fn GetModuleInformation(
                    hprocess: HANDLE,
                    hmodule: HMODULE,
                    lpmodinfo: *mut MODULEINFO,
                    cb: u32,
                ) -> BOOL;
            }

            pub type ENUM_PROCESS_MODULES_EX_FLAGS = u32;

            pub const LIST_MODULES_32BIT: ENUM_PROCESS_MODULES_EX_FLAGS = 1u32;
            pub const LIST_MODULES_64BIT: ENUM_PROCESS_MODULES_EX_FLAGS = 2u32;
            pub const LIST_MODULES_ALL: ENUM_PROCESS_MODULES_EX_FLAGS = 3u32;
            pub const LIST_MODULES_DEFAULT: ENUM_PROCESS_MODULES_EX_FLAGS = 0u32;

            #[repr(C)]
            #[derive(Clone, Copy)]
            pub struct MODULEINFO {
                pub lpBaseOfDll: *mut core::ffi::c_void,
                pub SizeOfImage: u32,
                pub EntryPoint: *mut core::ffi::c_void,
            }
        }

        pub mod Threading {
            use super::super::Foundation::{BOOL, DWORD, HANDLE, PCWSTR, PWSTR};

            extern "system" {
                pub fn OpenProcess(dwdesiredaccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD)
                    -> HANDLE;
                pub fn GetCurrentProcessId() -> DWORD;
                pub fn GetCurrentThreadId() -> DWORD;
                pub fn IsWow64Process(hprocess: HANDLE, wow64process: *mut BOOL) -> BOOL;
                pub fn QueryFullProcessImageNameW(
                    hprocess: HANDLE,
                    dwflags: DWORD,
                    lpexefilename: PWSTR,
                    lpdwsize: *mut DWORD,
                ) -> BOOL;
                pub fn CreateMutexW(
                    lpmutexattributes: *const core::ffi::c_void,
                    binitialowner: BOOL,
                    lpname: PCWSTR,
                ) -> HANDLE;
                pub fn ReleaseMutex(hmutex: HANDLE) -> BOOL;
            }

            pub const PROCESS_TERMINATE: DWORD = 0x0001;
            pub const PROCESS_VM_OPERATION: DWORD = 0x0008;
            pub const PROCESS_VM_READ: DWORD = 0x0010;
            pub const PROCESS_VM_WRITE: DWORD = 0x0020;
            pub const PROCESS_QUERY_INFORMATION: DWORD = 0x0400;
            pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
            pub const PROCESS_ALL_ACCESS: DWORD = 0x1FFFFF;
            pub const SYNCHRONIZE: DWORD = 0x0010_0000;
        }

        pub mod SystemInformation {
            use super::super::Foundation::{DWORD, WORD};

            extern "system" {
                pub fn GetSystemInfo(lpsysteminfo: *mut SYSTEM_INFO);
            }

            #[repr(C)]
            #[derive(Clone, Copy)]
            pub struct SYSTEM_INFO {
                pub wProcessorArchitecture: WORD,
                pub wReserved: WORD,
                pub dwPageSize: DWORD,
                pub lpMinimumApplicationAddress: *mut core::ffi::c_void,
                pub lpMaximumApplicationAddress: *mut core::ffi::c_void,
                pub dwActiveProcessorMask: usize,
                pub dwNumberOfProcessors: DWORD,
                pub dwProcessorType: DWORD,
                pub dwAllocationGranularity: DWORD,
                pub wProcessorLevel: WORD,
                pub wProcessorRevision: WORD,
            }

            pub const PROCESSOR_ARCHITECTURE_AMD64: WORD = 9;
            pub const PROCESSOR_ARCHITECTURE_INTEL: WORD = 0;
        }

        pub mod LibraryLoader {
            use super::super::Foundation::HMODULE;
            pub type HINSTANCE = HMODULE;

            extern "system" {
                pub fn GetModuleHandleW(lpmodulename: *const u16) -> HMODULE;
                pub fn GetProcAddress(
                    hmodule: HMODULE,
                    lpprocname: *const u8,
                ) -> *mut core::ffi::c_void;
            }
        }

        pub mod Console {
            use super::super::Foundation::{BOOL, DWORD, HANDLE};

            extern "system" {
                pub fn GetConsoleMode(hconsolehandle: HANDLE, lpmode: *mut DWORD) -> BOOL;
                pub fn SetConsoleMode(hconsolehandle: HANDLE, dwmode: DWORD) -> BOOL;
                pub fn AttachConsole(dwprocessid: DWORD) -> BOOL;
                pub fn GetConsoleOutputCP() -> u32;
                pub fn SetConsoleOutputCP(dwcodepage: u32) -> BOOL;
                pub fn GetStdHandle(nstdhandle: DWORD) -> HANDLE;
            }

            pub const ATTACH_PARENT_PROCESS: DWORD = 0xFFFF_FFFF;
            pub const STD_OUTPUT_HANDLE: DWORD = 0xFFFF_FFFD;
        }
    }

    pub mod Storage {
        pub mod FileSystem {
            use super::super::Foundation::{BOOL, DWORD};

            extern "system" {
                pub fn GetFileAttributesW(lpfilename: *const u16) -> DWORD;
                pub fn CreateDirectoryW(
                    lpathname: *const u16,
                    lpsecurityattributes: *const core::ffi::c_void,
                ) -> BOOL;
                pub fn RemoveDirectoryW(lppathname: *const u16) -> BOOL;
                pub fn GetCurrentDirectoryW(nbufferlength: DWORD, lpbuffer: *mut u16) -> DWORD;
                pub fn GetShortPathNameW(
                    lpszlongpath: *const u16,
                    lpszshortpath: *mut u16,
                    cchbuffer: DWORD,
                ) -> DWORD;
            }

            pub const INVALID_FILE_ATTRIBUTES: DWORD = 0xFFFF_FFFF;
            pub const FILE_ATTRIBUTE_DIRECTORY: DWORD = 0x0000_0010;
            pub const FILE_ATTRIBUTE_READONLY: DWORD = 0x0000_0001;
        }
    }

    pub mod UI {
        pub mod Input {
            pub mod KeyboardAndMouse {
                use super::super::super::Foundation::{BOOL, HWND};

                extern "system" {
                    pub fn GetAsyncKeyState(vkey: i32) -> i16;
                    pub fn RegisterHotKey(
                        hwnd: HWND,
                        id: i32,
                        fsmodifiers: HOT_KEY_MODIFIERS,
                        vk: u32,
                    ) -> BOOL;
                    pub fn UnregisterHotKey(hwnd: HWND, id: i32) -> BOOL;
                }

                pub type HOT_KEY_MODIFIERS = u32;

                pub const MOD_ALT: HOT_KEY_MODIFIERS = 0x0001;
                pub const MOD_CONTROL: HOT_KEY_MODIFIERS = 0x0002;
                pub const MOD_SHIFT: HOT_KEY_MODIFIERS = 0x0004;
                pub const MOD_NOREPEAT: HOT_KEY_MODIFIERS = 0x4000;

                pub const VK_P: i32 = 0x50;
                pub const VK_LCONTROL: i32 = 0xA2;
                pub const VK_RCONTROL: i32 = 0xA3;
                pub const VK_MENU: i32 = 0x12;
                pub const VK_LSHIFT: i32 = 0xA0;
                pub const VK_RSHIFT: i32 = 0xA1;
                pub const VK_ESCAPE: i32 = 0x1B;
                pub const VK_SPACE: i32 = 0x20;
            }
        }

        pub mod Shell {
            use super::super::Foundation::{BOOL, DWORD, HANDLE, HWND};
            use super::WindowsAndMessaging::HICON;

            extern "system" {
                pub fn ShellExecuteW(
                    hwnd: HWND,
                    lpoperation: *const u16,
                    lpfile: *const u16,
                    lpparameters: *const u16,
                    lpdirectory: *const u16,
                    nshowcmd: i32,
                ) -> HANDLE;
                pub fn Shell_NotifyIconW(
                    dwmessage: NOTIFY_ICON_MESSAGE,
                    lpdata: *const NOTIFYICONDATAW,
                ) -> BOOL;
            }

            pub type NOTIFY_ICON_MESSAGE = u32;

            pub const NIM_ADD: NOTIFY_ICON_MESSAGE = 0x0000_0000;
            pub const NIM_MODIFY: NOTIFY_ICON_MESSAGE = 0x0000_0001;
            pub const NIM_DELETE: NOTIFY_ICON_MESSAGE = 0x0000_0002;

            pub const NIF_MESSAGE: DWORD = 0x0000_0001;
            pub const NIF_ICON: DWORD = 0x0000_0002;
            pub const NIF_TIP: DWORD = 0x0000_0004;
            pub const NIF_INFO: DWORD = 0x0000_0010;

            #[repr(C)]
            #[derive(Clone, Copy)]
            pub struct NOTIFYICONDATAW {
                pub cbSize: DWORD,
                pub hWnd: HWND,
                pub uID: u32,
                pub uFlags: u32,
                pub uCallbackMessage: u32,
                pub hIcon: HICON,
                pub szTip: [u16; 128],
                pub dwState: DWORD,
                pub dwStateMask: DWORD,
                pub szInfo: [u16; 256],
                pub uTimeoutOrVersion: u32,
                pub szInfoTitle: [u16; 64],
                pub dwInfoFlags: DWORD,
                pub guidItem: GUID,
                pub hBalloonIcon: HICON,
            }

            impl Default for NOTIFYICONDATAW {
                fn default() -> Self {
                    unsafe { core::mem::zeroed() }
                }
            }

            #[repr(C)]
            #[derive(Clone, Copy, Default)]
            pub struct GUID {
                pub data1: u32,
                pub data2: u16,
                pub data3: u16,
                pub data4: [u8; 8],
            }
        }

        pub mod WindowsAndMessaging {
            use super::super::Foundation::{
                BOOL, HWND, LPARAM, LRESULT, PCWSTR, POINT, UINT, WPARAM,
            };
            use super::super::System::LibraryLoader::HINSTANCE;

            extern "system" {
                pub fn GetForegroundWindow() -> HWND;
                pub fn SetForegroundWindow(hwnd: HWND) -> BOOL;
                pub fn ShowWindow(hwnd: HWND, ncmdshow: i32) -> BOOL;
                pub fn FindWindowW(lpclassname: PCWSTR, lpwindowname: PCWSTR) -> HWND;
                pub fn FindWindowExW(
                    hwndparent: HWND,
                    hwndchildafter: HWND,
                    lpszclass: PCWSTR,
                    lpszwindow: PCWSTR,
                ) -> HWND;
                pub fn GetCursorPos(lppoint: *mut POINT) -> BOOL;
                pub fn GetSystemMetrics(nindex: SYSTEM_METRICS) -> i32;
                pub fn GetMessageW(
                    lpmsg: *mut MSG,
                    hwnd: HWND,
                    wmsgfiltermint: UINT,
                    wmsgfiltermax: UINT,
                ) -> BOOL;
                pub fn TranslateMessage(lpmsg: *const MSG) -> BOOL;
                pub fn DispatchMessageW(lpmsg: *const MSG) -> LRESULT;
                pub fn PostMessageW(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> BOOL;
                pub fn PostQuitMessage(nexitcode: i32);
                pub fn DefWindowProcW(
                    hwnd: HWND,
                    msg: u32,
                    wparam: WPARAM,
                    lparam: LPARAM,
                ) -> LRESULT;
                pub fn RegisterClassW(lpwc: *const WNDCLASSW) -> u16;
                pub fn CreateWindowExW(
                    dw_exstyle: u32,
                    lpclassname: PCWSTR,
                    lpwindowname: PCWSTR,
                    dwstyle: u32,
                    x: i32,
                    y: i32,
                    nwidth: i32,
                    nheight: i32,
                    hwndparent: HWND,
                    hmenu: HMENU,
                    hinstance: HINSTANCE,
                    lpparam: *const core::ffi::c_void,
                ) -> HWND;
                pub fn DestroyWindow(hwnd: HWND) -> BOOL;
                pub fn GetWindowLongPtrW(hwnd: HWND, nindex: WINDOW_LONG_PTR_INDEX) -> isize;
                pub fn SetWindowLongPtrW(
                    hwnd: HWND,
                    nindex: WINDOW_LONG_PTR_INDEX,
                    dwnewlong: isize,
                ) -> isize;
                pub fn LoadIconW(hinstance: HINSTANCE, lpiconname: PCWSTR) -> HICON;
                pub fn CreatePopupMenu() -> HMENU;
                pub fn DestroyMenu(hmenu: HMENU) -> BOOL;
                pub fn AppendMenuW(
                    hmenu: HMENU,
                    uflags: MENU_ITEM_FLAGS,
                    uidnewitem: usize,
                    lpnewitem: PCWSTR,
                ) -> BOOL;
                pub fn TrackPopupMenu(
                    hmenu: HMENU,
                    fuflags: TRACK_POPUP_FLAGS,
                    x: i32,
                    y: i32,
                    nreserved: i32,
                    hwnd: HWND,
                    rct: *const core::ffi::c_void,
                ) -> BOOL;
            }

            pub type HMENU = *mut core::ffi::c_void;
            pub type HICON = *mut core::ffi::c_void;
            pub type HCURSOR = *mut core::ffi::c_void;
            pub type HBRUSH = *mut core::ffi::c_void;
            pub type MENU_ITEM_FLAGS = u32;
            pub type TRACK_POPUP_FLAGS = u32;
            pub type WINDOW_LONG_PTR_INDEX = i32;
            pub type SYSTEM_METRICS = i32;
            pub type WNDCLASS_STYLE = u32;

            pub const SW_RESTORE: i32 = 9;
            pub const SM_CXSCREEN: SYSTEM_METRICS = 0;
            pub const SM_CYSCREEN: SYSTEM_METRICS = 1;

            pub const HWND_MESSAGE: HWND = -3isize as HWND;
            pub const IDI_APPLICATION: PCWSTR = 32512isize as PCWSTR;
            pub const MF_STRING: MENU_ITEM_FLAGS = 0x0000_0000;
            pub const TPM_RIGHTBUTTON: TRACK_POPUP_FLAGS = 0x0002;

            pub const GWLP_USERDATA: WINDOW_LONG_PTR_INDEX = -21;

            pub const WM_USER: u32 = 0x0400;
            pub const WM_APP: u32 = 0x8000;
            pub const WM_COMMAND: u32 = 0x0111;
            pub const WM_HOTKEY: u32 = 0x0312;
            pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
            pub const WM_RBUTTONUP: u32 = 0x0205;

            pub type WNDPROC = Option<
                unsafe extern "system" fn(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT,
            >;

            #[repr(C)]
            #[derive(Clone, Copy)]
            pub struct MSG {
                pub hwnd: HWND,
                pub message: u32,
                pub wParam: WPARAM,
                pub lParam: LPARAM,
                pub time: u32,
                pub pt: POINT,
            }

            impl Default for MSG {
                fn default() -> Self {
                    unsafe { core::mem::zeroed() }
                }
            }

            #[repr(C)]
            #[derive(Clone, Copy)]
            pub struct WNDCLASSW {
                pub style: WNDCLASS_STYLE,
                pub lpfnWndProc: WNDPROC,
                pub cbClsExtra: i32,
                pub cbWndExtra: i32,
                pub hInstance: HINSTANCE,
                pub hIcon: HICON,
                pub hCursor: HCURSOR,
                pub hbrBackground: HBRUSH,
                pub lpszMenuName: PCWSTR,
                pub lpszClassName: PCWSTR,
            }

            impl Default for WNDCLASSW {
                fn default() -> Self {
                    unsafe { core::mem::zeroed() }
                }
            }
        }
    }
}
