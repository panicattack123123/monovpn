use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use mono_core::win::{
    apply_dwm_style, get_foreground_hwnd, hide_hwnd, is_window_visible, park_hwnd_offscreen,
    position_hwnd_on_cursor_monitor, show_hwnd_on_cursor_monitor, spawn_hidden_poll_guard,
    to_wide, wake_hidden_hwnd,
};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, OpenEventW, OpenProcessToken, SetEvent,
    WaitForSingleObject, CREATE_NO_WINDOW, EVENT_MODIFY_STATE,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    PeekMessageW, MSG, PM_REMOVE, SW_SHOW, WM_HOTKEY,
};

pub fn append_app_log(msg: &str) {
    let dir = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("monovpn");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("monovpn.log");
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 256 * 1024 {
            let _ = std::fs::remove_file(&path);
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let _ = writeln!(f, "[{}] {}", ts, msg);
    }
}

pub fn kill_stale_singbox() {
    let _ = Command::new("taskkill.exe")
        .args(["/F", "/IM", "sing-box.exe"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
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
            if handle.is_null() {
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
                CloseHandle(handle);
                return None;
            }
            Some(Self { handle })
        }
    }

    pub fn assign(&self, raw_proc_handle: isize) {
        if !self.handle.is_null() && raw_proc_handle != 0 {
            unsafe {
                let _ = AssignProcessToJobObject(self.handle, raw_proc_handle as HANDLE);
            }
        }
    }
}

impl Drop for ChildJobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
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
        let ev = OpenEventW(EVENT_MODIFY_STATE, 0, ev_w.as_ptr());
        if !ev.is_null() {
            SetEvent(ev);
            CloseHandle(ev);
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

    pub fn wait_show_requested(&self, timeout_ms: u32) -> bool {
        if self.show_event.is_null() {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
            return false;
        }
        unsafe { WaitForSingleObject(self.show_event, timeout_ms) == WAIT_OBJECT_0 }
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
            if !self.show_event.is_null() {
                CloseHandle(self.show_event);
            }
            if !self.mutex.is_null() {
                CloseHandle(self.mutex);
            }
        }
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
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

pub fn relaunch_as_admin() -> Result<(), String> {
    relaunch_as_admin_with_args("")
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

pub fn set_system_proxy(enable: bool, server_addr: &str) -> Result<(), String> {
    unsafe {
        let key_w = to_wide(INET_SETTINGS_KEY);
        let mut hkey = std::ptr::null_mut();
        let open_res = RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_WRITE, &mut hkey);
        if open_res != 0 {
            return Err(format!("RegOpenKeyExW failed: {}", open_res));
        }

        let val_enable_w = to_wide("ProxyEnable");
        let enable_val: u32 = if enable { 1 } else { 0 };
        let r1 = RegSetValueExW(
            hkey,
            val_enable_w.as_ptr(),
            0,
            REG_DWORD,
            &enable_val as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        );

        let mut r2 = 0;
        let mut r3 = 0;
        if enable {
            let val_srv_w = to_wide("ProxyServer");
            let srv_w = to_wide(server_addr);
            r2 = RegSetValueExW(
                hkey,
                val_srv_w.as_ptr(),
                0,
                REG_SZ,
                srv_w.as_ptr() as *const u8,
                (srv_w.len() * 2) as u32,
            );

            let val_ovr_w = to_wide("ProxyOverride");
            let ovr_w = to_wide(
                "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*.*;172.30.*;172.31.*;192.168.*;<local>",
            );
            r3 = RegSetValueExW(
                hkey,
                val_ovr_w.as_ptr(),
                0,
                REG_SZ,
                ovr_w.as_ptr() as *const u8,
                (ovr_w.len() * 2) as u32,
            );
        }

        RegCloseKey(hkey);

        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );

        if r1 == 0 && r2 == 0 && r3 == 0 {
            Ok(())
        } else {
            Err(format!("Не удалось обновить системный прокси: {}, {}, {}", r1, r2, r3))
        }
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
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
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
    let out = Command::new("schtasks.exe")
        .args(["/Delete", "/F", "/TN", TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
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

        let out = Command::new("schtasks.exe")
            .args(["/Create", "/F", "/TN", TASK_NAME, "/XML"])
            .arg(&xml_path)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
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
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        if handle.is_null() {
            CloseClipboard();
            return None;
        }
        let ptr = GlobalLock(handle) as *const u16;
        if ptr.is_null() {
            CloseClipboard();
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 && len < 256 * 1024 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        GlobalUnlock(handle);
        CloseClipboard();
        Some(text)
    }
}

pub fn spawn_hotkey_listener(
    tx: Sender<()>,
    stop: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
    hwnd: isize,
) {
    std::thread::spawn(move || unsafe {
        let mut registered = false;
        let mut last_attempt: Option<Instant> = None;
        let mut backoff = Duration::from_secs(2);
        let mut logged_failure = false;
        let mut msg: MSG = std::mem::zeroed();
        while !stop.load(Ordering::Relaxed) {
            let want = enabled.load(Ordering::Relaxed);
            if want && !registered {
                let due = last_attempt
                    .map(|t| t.elapsed() >= backoff)
                    .unwrap_or(true);
                if due {
                    last_attempt = Some(Instant::now());
                    if RegisterHotKey(
                        std::ptr::null_mut(),
                        1,
                        MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                        b'V' as u32,
                    ) != 0
                    {
                        registered = true;
                        backoff = Duration::from_secs(2);
                        logged_failure = false;
                    } else {
                        if !logged_failure {
                            let err = GetLastError();
                            append_app_log(&format!(
                                "RegisterHotKey(Ctrl+Alt+V) failed (err={}); retrying with backoff",
                                err
                            ));
                            logged_failure = true;
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(60));
                    }
                }
            } else if !want {
                if registered {
                    UnregisterHotKey(std::ptr::null_mut(), 1);
                    registered = false;
                }
                last_attempt = None;
                backoff = Duration::from_secs(2);
                logged_failure = false;
            }

            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_HOTKEY && msg.wParam == 1 {
                    let _ = tx.send(());
                    wake_hidden_hwnd(hwnd);
                }
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        if registered {
            UnregisterHotKey(std::ptr::null_mut(), 1);
        }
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

        let out = Command::new("schtasks.exe")
            .args(["/Create", "/F", "/TN", "MonovpnXmlSchemaTest", "/XML"])
            .arg(&path)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();

        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", "MonovpnXmlSchemaTest"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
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
