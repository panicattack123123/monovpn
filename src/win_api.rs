use std::ffi::OsStr;
use std::io::Write;
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use mono_core::win::{
    apply_dwm_style_for_theme, get_system_dpi, hide_hwnd, hide_window_and_restore_focus,
    is_window_visible, park_hwnd_offscreen, position_hwnd_on_cursor_monitor,
    show_window_fullscreen_aware, to_wide, wake_hidden_hwnd, MonitorTarget, RevealOptions,
    WindowAnchor,
};

static HOTKEY_THREAD_ID: AtomicU32 = AtomicU32::new(0);

static SYSTEM_PROXY_LOCK: Mutex<()> = Mutex::new(());
static LOG_LOCK: Mutex<()> = Mutex::new(());
static POWER_RESUME_SEQ: AtomicU64 = AtomicU64::new(0);
static NETWORK_CHANGE_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn power_resume_seq() -> u64 {
    POWER_RESUME_SEQ.load(Ordering::SeqCst)
}

pub fn network_change_seq() -> u64 {
    NETWORK_CHANGE_SEQ.load(Ordering::SeqCst)
}

pub fn should_hide_tray() -> bool {
    mono_core::win::should_hide_child_tray()
}

pub fn emergency_reset_system_proxy() {
    // Panic/shutdown hooks must not deadlock if interrupted inside a registry
    // transaction. The on-disk lease permits recovery on the next launch.
    if let Ok(_guard) = SYSTEM_PROXY_LOCK.try_lock() {
        if let Err(e) = recover_proxy_lease() {
            append_app_log(&format!("Failed to restore system proxy: {}", e));
        }
    }
}

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetHandleInformation, GetLastError, LocalFree, ERROR_ACCESS_DENIED,
    ERROR_ALREADY_EXISTS, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, WAIT_OBJECT_0,
    WPARAM,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToAlias, NotifyRouteChange2, MIB_IPFORWARD_ROW2,
    MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Console::{
    AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, GetConsoleWindow, GetStdHandle,
    SetConsoleCtrlHandler, CTRL_C_EVENT, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, GetCurrentThreadId, OpenEventW, OpenProcess,
    OpenProcessToken, QueryFullProcessImageNameW, SetEvent, WaitForSingleObject, CREATE_NO_WINDOW,
    EVENT_MODIFY_STATE, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, KillTimer,
    PostThreadMessageW, RegisterClassW, SetTimer, TranslateMessage, UnregisterClassW, MSG,
    PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMECRITICAL, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, SW_SHOW,
    WM_APP, WM_ENDSESSION, WM_HOTKEY, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_QUIT, WM_TIMER,
    WNDCLASSW, WS_OVERLAPPED,
};

pub fn append_app_log(msg: &str) {
    // Non-deadlocking lock acquisition so panic hooks inside any thread never hang
    let mut guard = None;
    for _ in 0..5 {
        match LOG_LOCK.try_lock() {
            Ok(g) => {
                guard = Some(g);
                break;
            }
            Err(std::sync::TryLockError::Poisoned(p)) => {
                guard = Some(p.into_inner());
                break;
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    let dir = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("monovpn");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("monovpn.log");
    let mut fallback_truncate = false;
    if guard.is_some()
        && std::fs::metadata(&path)
            .map(|m| m.len() > 256 * 1024)
            .unwrap_or(false)
    {
        let old_path = dir.join("monovpn.log.old");
        let _ = std::fs::remove_file(&old_path);
        if std::fs::rename(&path, &old_path).is_err() {
            fallback_truncate = true;
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true);
    if fallback_truncate {
        opts.write(true).truncate(true);
    } else {
        opts.append(true);
    }

    if let Ok(mut f) = opts.open(&path) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let _ = writeln!(f, "[{}] {}", ts, msg);
    }
    drop(guard);
}

#[inline]
fn is_valid_win_handle(h: HANDLE) -> bool {
    !h.is_null() && h != INVALID_HANDLE_VALUE
}

/// Returns a guaranteed existing directory suitable for `Command::current_dir`,
/// checking `preferred` first, then current_dir, then current_exe's parent, then `%TEMP%`.
pub fn fallback_working_dir(preferred: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = preferred {
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(cur) = std::env::current_dir() {
        if cur.is_dir() {
            return Some(cur);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.is_dir() {
                return Some(parent.to_path_buf());
            }
        }
    }
    let tmp = std::env::temp_dir();
    if tmp.is_dir() {
        Some(tmp)
    } else {
        None
    }
}

/// Safe process builder for a Windows GUI app:
/// - explicitly sets stdin/stdout/stderr to `Stdio::null()` so broken/closed parent handles
///   never fail `DuplicateHandle` with `ERROR_INVALID_HANDLE` (os error 6);
/// - sets `CREATE_NO_WINDOW` (never combined with `DETACHED_PROCESS`);
/// - ensures a valid working directory when the process cwd is missing/inaccessible.
pub fn new_hidden_command<S: AsRef<OsStr>>(program: S) -> Command {
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    if !std::env::current_dir().map(|d| d.is_dir()).unwrap_or(false) {
        if let Some(fallback) = fallback_working_dir(None) {
            cmd.current_dir(fallback);
        }
    }
    cmd
}

/// Creates a closed-write-end anonymous pipe whose read end acts as an immediate-EOF `Stdio`
/// when `\\.\NUL` (`Stdio::null()`) is unavailable or returns `ERROR_INVALID_HANDLE`.
pub fn create_eof_stdin_stdio() -> std::io::Result<Stdio> {
    unsafe {
        let mut read_h: HANDLE = std::ptr::null_mut();
        let mut write_h: HANDLE = std::ptr::null_mut();
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 0,
        };
        if CreatePipe(&mut read_h, &mut write_h, &sa, 0) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        CloseHandle(write_h);
        if !is_valid_win_handle(read_h) {
            return Err(std::io::Error::from_raw_os_error(6));
        }
        Ok(Stdio::from_raw_handle(read_h as _))
    }
}

pub fn nul_device_openable() -> Result<(), u32> {
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\NUL")
    {
        Ok(_) => Ok(()),
        Err(e) => Err(e.raw_os_error().unwrap_or(0) as u32),
    }
}

fn describe_std_handle(kind: u32) -> String {
    unsafe {
        let h = GetStdHandle(kind);
        if h.is_null() {
            "null(0)".to_string()
        } else if h == INVALID_HANDLE_VALUE {
            "invalid_handle_value(-1)".to_string()
        } else {
            let mut flags: u32 = 0;
            if GetHandleInformation(h, &mut flags) != 0 {
                format!("valid(0x{:x},flags=0x{:x})", h as usize, flags)
            } else {
                format!("stale_invalid(0x{:x},err={})", h as usize, GetLastError())
            }
        }
    }
}

/// Formats sanitized process-spawn diagnostics (no secrets/UUIDs/server hosts) for `monovpn.log`.
pub fn format_spawn_diagnostics(
    stage: &str,
    err: &std::io::Error,
    exe_exists: bool,
    work_dir_exists: bool,
    creation_flags: u32,
    stdio_desc: &str,
) -> String {
    let has_console = unsafe { !GetConsoleWindow().is_null() };
    let nul_status = nul_device_openable();
    format!(
        "process launch failed: stage={} os_err={:?} msg=\"{}\" exe_exists={} work_dir_exists={} creation_flags=0x{:08x} stdio=({}) has_console={} stdin={} stdout={} stderr={} nul_device={:?} elevated={}",
        stage,
        err.raw_os_error(),
        err,
        exe_exists,
        work_dir_exists,
        creation_flags,
        stdio_desc,
        has_console,
        describe_std_handle(STD_INPUT_HANDLE),
        describe_std_handle(STD_OUTPUT_HANDLE),
        describe_std_handle(STD_ERROR_HANDLE),
        nul_status,
        is_elevated(),
    )
}

/// Runs a hidden command capturing stdout/stderr with explicit stdio and a single controlled
/// anonymous-pipe stdin fallback if Windows returns `ERROR_INVALID_HANDLE` (os error 6).
pub fn output_hidden_command<S, F>(program: S, configure: F) -> std::io::Result<Output>
where
    S: AsRef<OsStr>,
    F: Fn(&mut Command),
{
    let prog = program.as_ref();
    let mut cmd = new_hidden_command(prog);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    configure(&mut cmd);
    match cmd.output() {
        Ok(out) => Ok(out),
        Err(e) if e.raw_os_error() == Some(6) => {
            append_app_log(&format_spawn_diagnostics(
                "output_spawn",
                &e,
                Path::new(prog).is_file(),
                std::env::current_dir().map(|d| d.is_dir()).unwrap_or(false),
                CREATE_NO_WINDOW,
                "stdin=null,stdout=piped,stderr=piped",
            ));
            let eof_stdin = create_eof_stdin_stdio()?;
            let mut fb = new_hidden_command(prog);
            fb.stdin(eof_stdin)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            configure(&mut fb);
            fb.output()
        }
        Err(e) => Err(e),
    }
}

fn is_pid_singbox(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !is_valid_win_handle(h) {
            return false;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        if !ok || len == 0 {
            return false;
        }
        let path_str = String::from_utf16_lossy(&buf[..len as usize]);
        Path::new(&path_str)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("sing-box.exe"))
            .unwrap_or(false)
    }
}

/// Runs inside the ephemeral `monovpn.exe --send-ctrl-c <pid>` helper process.
/// Isolates `AttachConsole`/`FreeConsole` completely away from the main GUI process.
pub fn run_send_ctrl_c_helper(pid: u32) -> i32 {
    if !is_pid_singbox(pid) {
        return 2;
    }
    unsafe {
        if !GetConsoleWindow().is_null() {
            let _ = FreeConsole();
        }
        if AttachConsole(pid) == 0 {
            return 4;
        }
        SetConsoleCtrlHandler(None, 1);
        let ok = GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) != 0;
        if ok {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = FreeConsole();
        SetConsoleCtrlHandler(None, 0);
        if ok { 0 } else { 3 }
    }
}

fn ctrl_c_helper_exe() -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    #[cfg(test)]
    {
        // Under `cargo test`, current_exe is the libtest harness (`deps/monovpn-<hash>.exe`).
        // Prefer the built `monovpn.exe` binary next to `deps/..` if present so tests exercise
        // the real isolated `--send-ctrl-c` helper without corrupting the test runner console.
        if let Some(deps_dir) = cur.parent() {
            if deps_dir.file_name().and_then(|s| s.to_str()) == Some("deps") {
                if let Some(profile_dir) = deps_dir.parent() {
                    let bin = profile_dir.join("monovpn.exe");
                    if bin.is_file() {
                        return Some(bin);
                    }
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            for rel in ["target\\debug\\monovpn.exe", "target\\release\\monovpn.exe"] {
                let bin = cwd.join(rel);
                if bin.is_file() {
                    return Some(bin);
                }
            }
        }
        return None;
    }
    #[cfg(not(test))]
    Some(cur)
}

fn send_ctrl_c_isolated(pid: u32) -> bool {
    let Some(helper_exe) = ctrl_c_helper_exe() else {
        return false;
    };
    let pid_str = pid.to_string();
    let spawn_res = match new_hidden_command(&helper_exe)
        .args(["--send-ctrl-c", &pid_str])
        .spawn()
    {
        Ok(c) => Ok(c),
        Err(e) if e.raw_os_error() == Some(6) => {
            if let Ok(eof_stdin) = create_eof_stdin_stdio() {
                new_hidden_command(&helper_exe)
                    .stdin(eof_stdin)
                    .args(["--send-ctrl-c", &pid_str])
                    .spawn()
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    };

    let mut helper = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            append_app_log(&format!(
                "Failed to spawn --send-ctrl-c helper for pid={}: {}",
                pid, e
            ));
            return false;
        }
    };

    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline {
        match helper.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => break,
        }
    }
    let _ = helper.kill();
    let _ = helper.wait();
    false
}

/// Attempts graceful shutdown via isolated `monovpn.exe --send-ctrl-c <pid>` helper so sing-box
/// runs `instance.Close()` (cleaning up Wintun, routes, DNS, WFP) without ever touching the
/// parent GUI process's console/STD handles. Falls back to `TerminateProcess`.
pub fn graceful_stop_child(child: &mut Child, timeout: Duration) -> bool {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    let pid = child.id();
    let signaled = send_ctrl_c_isolated(pid);

    if signaled {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        append_app_log(&format!(
            "sing-box (pid={}) did not exit within {}ms after CTRL_C_EVENT; forcing terminate",
            pid,
            timeout.as_millis()
        ));
    }

    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    if let Err(e) = child.kill() {
        append_app_log(&format!("child.kill() for pid={} failed: {}", pid, e));
    }
    let _ = child.wait();
    false
}

pub fn flush_dns_cache() {
    std::thread::spawn(|| {
        match output_hidden_command("ipconfig.exe", |cmd| {
            cmd.arg("/flushdns");
        }) {
            Ok(out) if !out.status.success() => {
                append_app_log(&format!("ipconfig /flushdns exited with {}", out.status));
            }
            Err(e) => {
                append_app_log(&format!("ipconfig /flushdns failed: {}", e));
            }
            _ => {}
        }
    });
}

pub fn kill_stale_singbox(expected_exe: Option<&Path>, runtime_config: &Path) {
    // Fast path: check if any sing-box.exe process exists at all
    let list_out = output_hidden_command("tasklist.exe", |cmd| {
        cmd.args(["/FI", "IMAGENAME eq sing-box.exe", "/FO", "CSV", "/NH"]);
    });
    if let Ok(out) = list_out {
        let text = String::from_utf8_lossy(&out.stdout);
        if !text.to_lowercase().contains("sing-box.exe") {
            return;
        }
    }

    // Kill only sing-box.exe instances belonging to monovpn (matching our exe path or runtime_config.json)
    let exe_esc = expected_exe
        .map(|p| p.to_string_lossy().replace('\'', "''"))
        .unwrap_or_default();
    let cfg_esc = runtime_config.to_string_lossy().replace('\'', "''");
    let data_dir_esc = std::env::var("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("monovpn").join("sing-box.exe"))
        .ok()
        .map(|p| p.to_string_lossy().replace('\'', "''"))
        .unwrap_or_default();

    let ps_script = format!(
        "$targetExe = '{}'; $dataExe = '{}'; $targetCfg = '{}'; \
         Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" | ForEach-Object {{ \
           $ep = [string]$_.ExecutablePath; $cl = [string]$_.CommandLine; \
           if (($targetExe -ne '' -and $ep -ieq $targetExe) -or \
               ($dataExe -ne '' -and $ep -ieq $dataExe) -or \
               ($targetCfg -ne '' -and $cl -and $cl.IndexOf($targetCfg, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)) {{ \
             Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop \
           }} \
         }}",
        exe_esc, data_dir_esc, cfg_esc
    );
    match output_hidden_command("powershell.exe", |cmd| {
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &ps_script]);
    }) {
        Ok(out) if !out.status.success() => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            append_app_log(&format!(
                "kill_stale_singbox failed (status={}): {}",
                out.status,
                stderr.trim()
            ));
        }
        Err(e) => {
            append_app_log(&format!("kill_stale_singbox spawn error: {}", e));
        }
        _ => {}
    }
}

unsafe extern "system" fn route_change_cb(
    _caller_context: *const core::ffi::c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if row.is_null() {
        return;
    }
    // React only to default route (0.0.0.0/0 or ::/0) changes on non-TUN physical interfaces
    if (*row).DestinationPrefix.PrefixLength != 0 {
        return;
    }
    let mut alias_buf = [0u16; 257];
    if ConvertInterfaceLuidToAlias(
        &(*row).InterfaceLuid,
        alias_buf.as_mut_ptr(),
        alias_buf.len(),
    ) == 0
    {
        let end = alias_buf.iter().position(|&c| c == 0).unwrap_or(alias_buf.len());
        let alias = String::from_utf16_lossy(&alias_buf[..end]).to_lowercase();
        if alias.contains("monovpn") || alias.contains("wintun") || alias.contains("loopback") {
            return;
        }
    }
    NETWORK_CHANGE_SEQ.fetch_add(1, Ordering::SeqCst);
}

pub struct NetworkRouteMonitor {
    handle: HANDLE,
}

unsafe impl Send for NetworkRouteMonitor {}
unsafe impl Sync for NetworkRouteMonitor {}

impl NetworkRouteMonitor {
    pub fn start() -> Option<Self> {
        unsafe {
            let mut handle: HANDLE = std::ptr::null_mut();
            let err = NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_change_cb),
                std::ptr::null(),
                0,
                &mut handle,
            );
            if err != 0 || handle.is_null() {
                append_app_log(&format!("NotifyRouteChange2 failed (err={})", err));
                return None;
            }
            Some(Self { handle })
        }
    }
}

impl Drop for NetworkRouteMonitor {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                let _ = CancelMibChangeNotify2(self.handle);
            }
        }
    }
}

pub struct ChildJobObject {
    handle: HANDLE,
}

unsafe impl Send for ChildJobObject {}
unsafe impl Sync for ChildJobObject {}

impl ChildJobObject {
    pub fn new() -> Option<Self> {
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if !is_valid_win_handle(handle) {
                let err = GetLastError();
                append_app_log(&format!(
                    "ChildJobObject stage=job_create failed (err={})",
                    err
                ));
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                let err = GetLastError();
                CloseHandle(handle);
                append_app_log(&format!(
                    "ChildJobObject stage=job_set_info failed (err={})",
                    err
                ));
                return None;
            }
            Some(Self { handle })
        }
    }

    pub fn assign(&self, raw_proc_handle: isize) -> Result<(), u32> {
        let proc_h = raw_proc_handle as HANDLE;
        if !is_valid_win_handle(self.handle) || !is_valid_win_handle(proc_h) {
            append_app_log(&format!(
                "ChildJobObject stage=job_assign skipped: invalid handle (job_valid={}, proc_valid={})",
                is_valid_win_handle(self.handle),
                is_valid_win_handle(proc_h),
            ));
            return Err(6);
        }
        unsafe {
            if AssignProcessToJobObject(self.handle, proc_h) == 0 {
                let err = GetLastError();
                append_app_log(&format!(
                    "ChildJobObject stage=job_assign failed (err={}); child cleanup will rely on shutdown",
                    err
                ));
                return Err(err);
            }
        }
        Ok(())
    }
}

impl Drop for ChildJobObject {
    fn drop(&mut self) {
        if is_valid_win_handle(self.handle) {
            let h = self.handle;
            self.handle = std::ptr::null_mut();
            unsafe {
                CloseHandle(h);
            }
        }
    }
}

const MUTEX_NAME: &str = "Local\\MonovpnSingleInstanceMutex";
const SHOW_EVENT_NAME: &str = "Local\\MonovpnShowWindowEvent";

pub struct SingleInstanceGuard {
    mutex: HANDLE,
    show_event: HANDLE,
}

unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

fn signal_existing_instance() {
    unsafe {
        let ev_w = to_wide(SHOW_EVENT_NAME);
        for attempt in 0..5 {
            let ev = OpenEventW(EVENT_MODIFY_STATE, 0, ev_w.as_ptr());
            if !ev.is_null() {
                SetEvent(ev);
                CloseHandle(ev);
                return;
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

impl SingleInstanceGuard {
    pub fn acquire() -> Option<Self> {
        unsafe {
            // Allow Medium-integrity launches to open/signal a High-integrity instance's mutex & event
            let sddl_w = to_wide("D:(A;;GA;;;AU)S:(ML;;NW;;;LW)");
            let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
            let has_sd = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) != 0;

            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let sa_ptr = if has_sd {
                &mut sa as *mut SECURITY_ATTRIBUTES
            } else {
                std::ptr::null_mut()
            };

            let mutex_w = to_wide(MUTEX_NAME);
            let mutex = CreateMutexW(sa_ptr, 1, mutex_w.as_ptr());
            let err = GetLastError();

            if mutex.is_null() {
                if has_sd && !sd.is_null() {
                    LocalFree(sd as _);
                }
                if err == ERROR_ACCESS_DENIED || err == ERROR_ALREADY_EXISTS {
                    signal_existing_instance();
                }
                return None;
            }
            if err == ERROR_ALREADY_EXISTS {
                CloseHandle(mutex);
                if has_sd && !sd.is_null() {
                    LocalFree(sd as _);
                }
                signal_existing_instance();
                return None;
            }

            let ev_w = to_wide(SHOW_EVENT_NAME);
            let show_event = CreateEventW(sa_ptr, 0, 0, ev_w.as_ptr());
            if has_sd && !sd.is_null() {
                LocalFree(sd as _);
            }
            Some(Self { mutex, show_event })
        }
    }

    pub fn wait_show_until_signaled(&self) -> bool {
        if self.show_event.is_null() {
            return false;
        }
        unsafe { WaitForSingleObject(self.show_event, INFINITE) == WAIT_OBJECT_0 }
    }

    pub fn signal_waiter(&self) {
        if !self.show_event.is_null() {
            unsafe {
                SetEvent(self.show_event);
            }
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            if is_valid_win_handle(self.show_event) {
                let h = self.show_event;
                self.show_event = std::ptr::null_mut();
                CloseHandle(h);
            }
            if is_valid_win_handle(self.mutex) {
                let h = self.mutex;
                self.mutex = std::ptr::null_mut();
                CloseHandle(h);
            }
        }
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
            || !is_valid_win_handle(token)
        {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn build_relaunch_args(extra_no_elevate: bool) -> String {
    let mut parts = Vec::new();
    if extra_no_elevate {
        parts.push("--no-elevate");
    }
    if std::env::args().any(|a| a == "--no-tray") {
        parts.push("--no-tray");
    }
    parts.join(" ")
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let args = build_relaunch_args(true);
    relaunch_as_admin_with_args(&args)
}

pub fn relaunch_as_admin_with_args(args: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_str = exe.to_string_lossy().to_string();
    let verb = to_wide("runas");
    let file = to_wide(&exe_str);
    let params = to_wide(args);
    let params_ptr = if args.is_empty() {
        std::ptr::null()
    } else {
        params.as_ptr()
    };
    unsafe {
        let res = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params_ptr,
            std::ptr::null(),
            SW_SHOW,
        );
        if (res as isize) <= 32 {
            return Err("Не удалось запросить права администратора".to_string());
        }
    }
    Ok(())
}

const INET_SETTINGS_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

// These are the only Internet Settings values this application owns.
const PROXY_FIELDS: [&str; 3] = ["ProxyServer", "ProxyOverride", "ProxyEnable"];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ProxyValue {
    kind: u32,
    bytes: Vec<u8>,
}
type ProxySnapshot = [Option<ProxyValue>; 3];

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ProxyLease {
    previous: ProxySnapshot,
    installed: ProxySnapshot,
    claimed: [bool; 3],
}

trait ProxyStore {
    fn read(&mut self, field: usize) -> Result<Option<ProxyValue>, String>;
    fn write(&mut self, field: usize, value: Option<&ProxyValue>) -> Result<(), String>;
}

impl ProxyLease {
    fn capture(store: &mut impl ProxyStore, installed: ProxySnapshot) -> Result<Self, String> {
        let previous = [store.read(0)?, store.read(1)?, store.read(2)?];
        Ok(Self { previous, installed, claimed: [false; 3] })
    }

    fn install(&mut self, store: &mut impl ProxyStore, mut record: impl FnMut(&Self) -> Result<(), String>) -> Result<(), String> {
        for i in 0..PROXY_FIELDS.len() {
            // If another program modified this field since capture, do not
            // claim it or overwrite it.
            if store.read(i)? != self.previous[i] {
                return Err(format!("{} changed during proxy activation", PROXY_FIELDS[i]));
            }
            if self.previous[i] != self.installed[i] {
                // Journal intent before the write, so even a crash between
                // the registry write and the next step can be recovered.
                self.claimed[i] = true;
                if let Err(e) = record(self) {
                    self.claimed[i] = false;
                    return Err(e);
                }
                store.write(i, self.installed[i].as_ref())?;
            }
        }
        Ok(())
    }

    /// Restore only values still matching what MonoVPN installed. A missing
    /// value is distinct from an empty string, and raw registry type/bytes
    /// are preserved. Failed writes leave the lease available for retry.
    fn restore(&self, store: &mut impl ProxyStore) -> Result<(), String> {
        let mut errors = Vec::new();
        // ProxyServer is coupled to ProxyEnable; an outside edit to the
        // server address represents a new owner of the switch as well.
        let server_owned = match store.read(0) {
            Ok(current) => current == self.installed[0] || current == self.previous[0],
            Err(e) => { errors.push(e); false }
        };
        for i in (0..PROXY_FIELDS.len()).rev() {
            if !self.claimed[i] || self.previous[i] == self.installed[i] || (i == 2 && !server_owned) {
                continue;
            }
            match store.read(i) {
                Ok(current) if current == self.installed[i] => {
                    if let Err(e) = store.write(i, self.previous[i].as_ref()) { errors.push(e); }
                }
                Ok(_) => {}, // already restored, or changed by the user
                Err(e) => errors.push(e),
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }
}

struct RegistryProxyStore(windows_sys::Win32::System::Registry::HKEY);
impl RegistryProxyStore {
    fn open() -> Result<Self, String> {
        let mut key = std::ptr::null_mut();
        let name = to_wide(INET_SETTINGS_KEY);
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, KEY_READ | KEY_WRITE, &mut key) };
        if rc != 0 { Err(format!("RegOpenKeyExW: {}", rc)) } else { Ok(Self(key)) }
    }
}
impl Drop for RegistryProxyStore {
    fn drop(&mut self) { unsafe { RegCloseKey(self.0); } }
}
impl ProxyStore for RegistryProxyStore {
    fn read(&mut self, field: usize) -> Result<Option<ProxyValue>, String> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
        let name = to_wide(PROXY_FIELDS[field]);
        for _ in 0..3 {
            let mut size = 0u32;
            let mut kind = 0u32;
            let rc = unsafe { RegQueryValueExW(self.0, name.as_ptr(), std::ptr::null_mut(), &mut kind, std::ptr::null_mut(), &mut size) };
            if rc == ERROR_FILE_NOT_FOUND { return Ok(None); }
            if rc != 0 { return Err(format!("Read {}: {}", PROXY_FIELDS[field], rc)); }
            let mut bytes = vec![0u8; size as usize];
            let rc = unsafe { RegQueryValueExW(self.0, name.as_ptr(), std::ptr::null_mut(), &mut kind, bytes.as_mut_ptr(), &mut size) };
            if rc == ERROR_FILE_NOT_FOUND { return Ok(None); }
            if rc == ERROR_MORE_DATA { continue; }
            if rc != 0 { return Err(format!("Read {}: {}", PROXY_FIELDS[field], rc)); }
            bytes.truncate(size as usize);
            return Ok(Some(ProxyValue { kind, bytes }));
        }
        Err(format!("{} changed while reading", PROXY_FIELDS[field]))
    }
    fn write(&mut self, field: usize, value: Option<&ProxyValue>) -> Result<(), String> {
        let name = to_wide(PROXY_FIELDS[field]);
        let rc = match value {
            Some(v) => unsafe { RegSetValueExW(self.0, name.as_ptr(), 0, v.kind, v.bytes.as_ptr(), v.bytes.len() as u32) },
            None => unsafe { RegDeleteValueW(self.0, name.as_ptr()) },
        };
        if rc == 0 || (value.is_none() && rc == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND) {
            Ok(())
        } else {
            Err(format!("Write {}: {}", PROXY_FIELDS[field], rc))
        }
    }
}

fn proxy_lease_path() -> PathBuf {
    crate::model::AppConfig::data_dir().join("system_proxy_lease.json")
}
fn proxy_string(value: &str) -> ProxyValue {
    ProxyValue { kind: REG_SZ, bytes: to_wide(value).into_iter().flat_map(u16::to_le_bytes).collect() }
}
fn installed_proxy(server: &str) -> ProxySnapshot {
    [
        Some(proxy_string(server)),
        Some(proxy_string("localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>")),
        Some(ProxyValue { kind: REG_DWORD, bytes: 1u32.to_le_bytes().to_vec() }),
    ]
}
fn notify_proxy_changed() {
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
    }
}

fn recover_proxy_lease() -> Result<(), String> {
    let path = proxy_lease_path();
    let raw = match std::fs::read(&path) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Read proxy recovery record: {}", e)),
    };
    let lease: ProxyLease = serde_json::from_slice(&raw)
        .map_err(|e| format!("Invalid proxy recovery record (left untouched): {}", e))?;
    let mut store = RegistryProxyStore::open()?;
    let result = lease.restore(&mut store);
    notify_proxy_changed();
    result?;
    std::fs::remove_file(path).map_err(|e| format!("Remove proxy recovery record: {}", e))
}

pub fn clear_stale_local_system_proxy(_mixed_port: u16) {
    // A localhost address alone is not proof of ownership. Old releases
    // without a recovery record cannot safely be recovered automatically.
    if let Err(e) = set_system_proxy(false, "") {
        append_app_log(&format!("Failed to recover previous proxy settings: {}", e));
    }
}

pub fn set_system_proxy(enable: bool, server_addr: &str) -> Result<(), String> {
    let _guard = SYSTEM_PROXY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    recover_proxy_lease()?;
    if !enable { return Ok(()); }

    let mut store = RegistryProxyStore::open()?;
    let mut lease = ProxyLease::capture(&mut store, installed_proxy(server_addr))?;
    // Record the exact previous state *before* any registry mutation.
    let path = proxy_lease_path();
    let record = |lease: &ProxyLease| {
        let bytes = serde_json::to_vec(lease).map_err(|e| e.to_string())?;
        mono_core::win::atomic_write(&path, &bytes).map_err(|e| format!("Save proxy recovery record: {}", e))
    };
    record(&lease)?;

    let result = lease.install(&mut store, record);
    notify_proxy_changed();
    if let Err(error) = result {
        // Restore only values that were actually changed to ours. Keep the
        // recovery record if rollback cannot complete now.
        let rollback = lease.restore(&mut store);
        notify_proxy_changed();
        match rollback {
            Ok(()) => {
                if let Err(e) = std::fs::remove_file(&path) {
                    return Err(format!("{}; recovery record retained: {}", error, e));
                }
                return Err(error);
            }
            Err(e) => return Err(format!("{}; rollback incomplete: {}", error, e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod proxy_tests {
    use super::*;
    struct FakeStore {
        values: ProxySnapshot,
        fail_field: Option<usize>,
    }
    impl ProxyStore for FakeStore {
        fn read(&mut self, i: usize) -> Result<Option<ProxyValue>, String> { Ok(self.values[i].clone()) }
        fn write(&mut self, i: usize, value: Option<&ProxyValue>) -> Result<(), String> {
            if self.fail_field == Some(i) { self.fail_field = None; return Err("injected registry failure".into()); }
            self.values[i] = value.cloned();
            Ok(())
        }
    }
    fn previous() -> ProxySnapshot {
        [Some(proxy_string("previous.invalid:8080")), None,
         Some(ProxyValue { kind: REG_DWORD, bytes: 0u32.to_le_bytes().to_vec() })]
    }
    #[test]
    fn proxy_lease_roundtrips_exact_values_and_missing_override() {
        let mut store = FakeStore { values: previous(), fail_field: None };
        let target = installed_proxy("127.0.0.1:1234");
        let lease = ProxyLease::capture(&mut store, target.clone()).unwrap();
        let mut decoded: ProxyLease = serde_json::from_slice(&serde_json::to_vec(&lease).unwrap()).unwrap();
        decoded.install(&mut store, |_| Ok(())).unwrap();
        assert_eq!(store.values, target);
        decoded.restore(&mut store).unwrap();
        assert_eq!(store.values, previous());
        decoded.restore(&mut store).unwrap();
        assert_eq!(store.values, previous());
    }
    #[test]
    fn proxy_lease_partial_failure_can_roll_back() {
        let mut store = FakeStore { values: previous(), fail_field: Some(1) };
        let mut lease = ProxyLease::capture(&mut store, installed_proxy("127.0.0.1:1234")).unwrap();
        assert!(lease.install(&mut store, |_| Ok(())).is_err());
        assert_ne!(store.values, previous());
        lease.restore(&mut store).unwrap();
        assert_eq!(store.values, previous());
    }

    #[test]
    fn proxy_lease_does_not_claim_existing_same_proxy_or_unwritten_fields() {
        let target = installed_proxy("127.0.0.1:1234");
        let mut store = FakeStore { values: target.clone(), fail_field: None };
        let mut lease = ProxyLease::capture(&mut store, target.clone()).unwrap();
        lease.install(&mut store, |_| Ok(())).unwrap();
        assert_eq!(lease.claimed, [false; 3]);
        lease.restore(&mut store).unwrap();
        assert_eq!(store.values, target);

        let mut store = FakeStore { values: previous(), fail_field: None };
        let mut lease = ProxyLease::capture(&mut store, target.clone()).unwrap();
        // Somebody changes a field before our transaction starts. Leave it
        // untouched even if that value happens to be the desired proxy value.
        store.values[0] = target[0].clone();
        assert!(lease.install(&mut store, |_| Ok(())).is_err());
        lease.restore(&mut store).unwrap();
        assert_eq!(store.values[0], target[0]);
        assert_eq!(store.values[1], previous()[1]);
        assert_eq!(store.values[2], previous()[2]);
    }

    #[test]
    fn proxy_lease_does_not_overwrite_manual_changes() {
        let mut store = FakeStore { values: previous(), fail_field: None };
        let mut lease = ProxyLease::capture(&mut store, installed_proxy("127.0.0.1:1234")).unwrap();
        lease.install(&mut store, |_| Ok(())).unwrap();
        let manual = Some(proxy_string("new.invalid:8080"));
        store.values[0] = manual.clone();
        let enable = store.values[2].clone();
        lease.restore(&mut store).unwrap();
        assert_eq!(store.values[0], manual);
        assert_eq!(store.values[2], enable);
        assert_eq!(store.values[1], None);
    }
}

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const APP_VAL: &str = "Monovpn";
const TASK_NAME: &str = "MonovpnAutostart";

#[derive(Debug, Clone, Copy, Default)]
pub struct AutostartState {
    pub enabled: bool,
    pub elevated: bool,
}

fn is_registry_autostart_enabled() -> bool {
    unsafe {
        let key_w = to_wide(RUN_KEY);
        let val_w = to_wide(APP_VAL);
        let mut hkey = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let mut size: u32 = 0;
        let res = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        );
        RegCloseKey(hkey);
        res == 0 && size > 0
    }
}

fn is_task_autostart_enabled() -> bool {
    output_hidden_command("schtasks.exe", |cmd| {
        cmd.args(["/Query", "/TN", TASK_NAME]);
    })
    .map(|o| o.status.success())
    .unwrap_or(false)
}

pub fn get_autostart_state() -> AutostartState {
    if is_task_autostart_enabled() {
        AutostartState {
            enabled: true,
            elevated: true,
        }
    } else if is_registry_autostart_enabled() {
        AutostartState {
            enabled: true,
            elevated: false,
        }
    } else {
        AutostartState {
            enabled: false,
            elevated: false,
        }
    }
}

fn set_registry_autostart(enable: bool) -> Result<(), String> {
    // Resolve current_exe before opening the registry key so no HKEY handle can ever leak on error.
    let cmd_opt = if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        Some(format!("\"{}\" --minimized", exe.display()))
    } else {
        None
    };

    unsafe {
        let key_w = to_wide(RUN_KEY);
        let val_w = to_wide(APP_VAL);
        let mut hkey = std::ptr::null_mut();
        let open_res = RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_WRITE, &mut hkey);
        if open_res != 0 {
            return Err(format!("RegOpenKeyExW failed: {}", open_res));
        }

        let res = if let Some(cmd) = cmd_opt {
            let cmd_w = to_wide(&cmd);
            RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                cmd_w.as_ptr() as *const u8,
                (cmd_w.len() * 2) as u32,
            )
        } else {
            RegDeleteValueW(hkey, val_w.as_ptr())
        };

        RegCloseKey(hkey);
        if res == 0 || (!enable && res == 2) {
            Ok(())
        } else {
            Err(format!("Ошибка реестра: {}", res))
        }
    }
}

fn delete_task_autostart() -> Result<(), String> {
    if !is_task_autostart_enabled() {
        return Ok(());
    }
    let out = output_hidden_command("schtasks.exe", |cmd| {
        cmd.args(["/Delete", "/F", "/TN", TASK_NAME]);
    })
    .map_err(|e| format!("Не удалось запустить schtasks: {}", e))?;

    if out.status.success() || !is_task_autostart_enabled() {
        Ok(())
    } else if !is_elevated() {
        Err("Для отключения задачи Планировщика нужны права администратора".to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "Не удалось удалить задачу автозапуска: {} {}",
            stdout.trim(),
            stderr.trim()
        ))
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn build_autostart_task_xml(exe: &str, exe_dir: &str, run_level: &str) -> Vec<u8> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <Triggers>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <Delay>PT4S</Delay>\r\n\
    </LogonTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
      <LogonType>InteractiveToken</LogonType>\r\n\
      <RunLevel>{}</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>false</AllowHardTerminate>\r\n\
    <StartWhenAvailable>true</StartWhenAvailable>\r\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
    <Enabled>true</Enabled>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>\"{}\"</Command>\r\n\
      <Arguments>--minimized</Arguments>\r\n\
      <WorkingDirectory>{}</WorkingDirectory>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>",
        run_level,
        xml_escape(exe),
        xml_escape(exe_dir)
    );

    let mut out = Vec::with_capacity(2 + xml.len() * 2);
    out.push(0xFF);
    out.push(0xFE);
    for u in xml.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Removes any duplicate `HKCU\...\Run\Monovpn` registry entry whenever the elevated
/// `MonovpnAutostart` Scheduled Task is present (prevents double launch at logon).
pub fn reconcile_autostart_no_duplicates() {
    if is_task_autostart_enabled() && is_registry_autostart_enabled() {
        let _ = set_registry_autostart(false);
    }
}

pub fn set_autostart(enable: bool, elevated: bool) -> Result<(), String> {
    if enable && elevated {
        if !is_elevated() {
            return Err("Для автозапуска без UAC нужны права администратора".to_string());
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe_dir = exe
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let xml_bytes =
            build_autostart_task_xml(&exe.display().to_string(), &exe_dir, "HighestAvailable");

        let dir = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("monovpn");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let xml_path = dir.join("autostart_task.xml");
        std::fs::write(&xml_path, &xml_bytes).map_err(|e| e.to_string())?;

        let out = output_hidden_command("schtasks.exe", |cmd| {
            cmd.args(["/Create", "/F", "/TN", TASK_NAME, "/XML"])
                .arg(&xml_path);
        })
        .map_err(|e| e.to_string())?;

        let _ = std::fs::remove_file(&xml_path);

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(format!("schtasks: {} {}", stdout.trim(), stderr.trim()));
        }
        let _ = set_registry_autostart(false);
        Ok(())
    } else if enable {
        delete_task_autostart()?;
        set_registry_autostart(true)
    } else {
        let reg_res = set_registry_autostart(false);
        delete_task_autostart()?;
        reg_res
    }
}

#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    pub hwid: String,
    pub device_os: String,
    pub os_version: String,
    pub device_model: String,
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let key_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let mut hkey = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut size: u32 = 0;
        let res = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        );
        if res != 0 || size == 0 {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (size as usize / 2) + 1];
        let res2 = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        if res2 != 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }
}

pub fn get_device_hwid() -> DeviceIdentity {
    let comp_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".to_string());
    let machine_guid = read_hklm_string("SOFTWARE\\Microsoft\\Cryptography", "MachineGuid")
        .unwrap_or_else(|| comp_name.clone());

    let mut hasher = Sha256::new();
    hasher.update(machine_guid.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
    let hwid = hex[..32].to_string();

    let build_str =
        read_hklm_string("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber")
            .unwrap_or_else(|| "22621".to_string());
    let build_num: u32 = build_str.trim().parse().unwrap_or(22621);
    let os_version = if build_num >= 22000 { "11" } else { "10" }.to_string();

    DeviceIdentity {
        hwid,
        device_os: "Windows".to_string(),
        os_version,
        device_model: comp_name,
    }
}

pub fn get_clipboard_text() -> Option<String> {
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        let mut opened = false;
        for attempt in 0..3 {
            if OpenClipboard(std::ptr::null_mut()) != 0 {
                opened = true;
                break;
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if !opened {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        if handle.is_null() {
            CloseClipboard();
            return None;
        }
        let byte_size = GlobalSize(handle);
        let max_units = (byte_size / 2).min(256 * 1024);
        if max_units == 0 {
            CloseClipboard();
            return None;
        }
        let ptr = GlobalLock(handle) as *const u16;
        if ptr.is_null() {
            CloseClipboard();
            return None;
        }
        let mut len = 0usize;
        while len < max_units && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        GlobalUnlock(handle);
        CloseClipboard();
        Some(text)
    }
}

unsafe extern "system" fn session_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 {
                emergency_reset_system_proxy();
            }
            0
        }
        WM_POWERBROADCAST => {
            let ev = wparam as u32;
            if ev == PBT_APMSUSPEND {
                append_app_log("System entering sleep/standby (PBT_APMSUSPEND)");
            } else if ev == PBT_APMRESUMEAUTOMATIC
                || ev == PBT_APMRESUMESUSPEND
                || ev == PBT_APMRESUMECRITICAL
            {
                append_app_log(&format!("System resumed from sleep (PBT={})", ev));
                POWER_RESUME_SEQ.fetch_add(1, Ordering::SeqCst);
            }
            1
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

const WM_APP_SYNC_HOTKEY: u32 = WM_APP + 51;
const HOTKEY_RETRY_TIMER_ID: usize = 7;

/// Wakes the blocking hotkey thread so it immediately applies `hotkey_enabled` or exits.
pub fn notify_hotkey_listener(quit: bool) {
    let tid = HOTKEY_THREAD_ID.load(Ordering::SeqCst);
    if tid != 0 {
        unsafe {
            let _ = PostThreadMessageW(
                tid,
                if quit { WM_QUIT } else { WM_APP_SYNC_HOTKEY },
                0,
                0,
            );
        }
    }
}

pub fn spawn_hotkey_listener(
    tx: Sender<()>,
    stop: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
    hwnd: isize,
) {
    std::thread::spawn(move || unsafe {
        HOTKEY_THREAD_ID.store(GetCurrentThreadId(), Ordering::SeqCst);

        // Hidden top-level window on this blocking GetMessageW thread so Windows logoff/shutdown
        // delivers WM_ENDSESSION and resets the system proxy reliably — strictly 0 wakeups/sec in idle.
        let class_name = to_wide("MonovpnSessionHelperClass");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(session_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: std::ptr::null_mut(),
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        let class_atom = RegisterClassW(&wc);
        let helper_hwnd = if class_atom != 0 {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } else {
            std::ptr::null_mut()
        };

        let mut registered = false;
        let mut backoff_ms: u32 = 2000;
        let mut logged_failure = false;

        let sync_reg = |reg: &mut bool, bo_ms: &mut u32, logged: &mut bool| {
            let want = enabled.load(Ordering::Relaxed);
            if want && !*reg {
                if RegisterHotKey(
                    std::ptr::null_mut(),
                    1,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    b'V' as u32,
                ) != 0
                {
                    *reg = true;
                    *bo_ms = 2000;
                    *logged = false;
                    if !helper_hwnd.is_null() {
                        KillTimer(helper_hwnd, HOTKEY_RETRY_TIMER_ID);
                    }
                } else {
                    if !*logged {
                        let err = GetLastError();
                        append_app_log(&format!(
                            "RegisterHotKey(Ctrl+Alt+V) failed (err={}); retrying with backoff",
                            err
                        ));
                        *logged = true;
                    }
                    if !helper_hwnd.is_null() {
                        SetTimer(helper_hwnd, HOTKEY_RETRY_TIMER_ID, *bo_ms, None);
                    }
                    *bo_ms = (*bo_ms).saturating_mul(2).min(60_000);
                }
            } else if !want {
                if *reg {
                    UnregisterHotKey(std::ptr::null_mut(), 1);
                    *reg = false;
                }
                if !helper_hwnd.is_null() {
                    KillTimer(helper_hwnd, HOTKEY_RETRY_TIMER_ID);
                }
                *bo_ms = 2000;
                *logged = false;
            }
        };

        sync_reg(&mut registered, &mut backoff_ms, &mut logged_failure);

        let mut msg: MSG = std::mem::zeroed();
        while !stop.load(Ordering::Relaxed) && GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0
        {
            if msg.message == WM_HOTKEY && msg.wParam == 1 {
                let _ = tx.send(());
                wake_hidden_hwnd(hwnd);
            } else if msg.message == WM_APP_SYNC_HOTKEY
                || (msg.message == WM_TIMER && msg.wParam == HOTKEY_RETRY_TIMER_ID)
            {
                sync_reg(&mut registered, &mut backoff_ms, &mut logged_failure);
            } else {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if registered {
            UnregisterHotKey(std::ptr::null_mut(), 1);
        }
        if !helper_hwnd.is_null() {
            KillTimer(helper_hwnd, HOTKEY_RETRY_TIMER_ID);
            DestroyWindow(helper_hwnd);
        }
        if class_atom != 0 {
            UnregisterClassW(class_name.as_ptr(), std::ptr::null_mut());
        }
        HOTKEY_THREAD_ID.store(0, Ordering::SeqCst);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_autostart_task_xml_accepted_by_schtasks() {
        let xml_bytes = build_autostart_task_xml(
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32",
            "LeastPrivilege",
        );
        assert!(xml_bytes.starts_with(&[0xFF, 0xFE]));
        let u16_units: Vec<u16> = xml_bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let decoded = String::from_utf16(&u16_units).unwrap();
        assert!(decoded.contains("encoding=\"UTF-16\""));
        assert!(decoded.contains("<Delay>PT4S</Delay>"));
        assert!(decoded.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));

        let path = std::env::temp_dir().join("monovpn_xml_schema_test.xml");
        std::fs::write(&path, &xml_bytes).unwrap();

        let out = output_hidden_command("schtasks.exe", |cmd| {
            cmd.args(["/Create", "/F", "/TN", "MonovpnXmlSchemaTest", "/XML"])
                .arg(&path);
        })
        .unwrap();

        let _ = output_hidden_command("schtasks.exe", |cmd| {
            cmd.args(["/Delete", "/F", "/TN", "MonovpnXmlSchemaTest"]);
        });
        let _ = std::fs::remove_file(&path);

        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let non_admin_access_denied = !is_elevated()
            && stderr.contains("Access is denied")
            && !stderr.contains("malformed")
            && !stderr.contains("encoding");
        assert!(
            out.status.success() || non_admin_access_denied,
            "schtasks XML validation failed: stdout={} stderr={}",
            stdout,
            stderr
        );
    }
}
