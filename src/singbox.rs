use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::model::{
    AppConfig, AppTrafficStat, ActiveConnection, ConnectionState, DomainTrafficStat,
    RoutingPreset, RuleAction, RuleTarget, ServerNode, TelemetrySnapshot, VpnMode,
};
use crate::parser::{fetch_subscription, fetch_subscription_via_proxy};
use crate::win_api::{
    append_app_log, clear_stale_local_system_proxy, create_eof_stdin_stdio,
    emergency_reset_system_proxy, fallback_working_dir, flush_dns_cache, format_spawn_diagnostics,
    get_device_hwid, graceful_stop_child, is_elevated, kill_stale_singbox, network_change_seq,
    new_hidden_command, nul_device_openable, output_hidden_command, power_resume_seq,
    set_system_proxy, ChildJobObject, NetworkRouteMonitor,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const SINGBOX_RELEASE_URL: &str =
    "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip";
// Official GitHub Release SHA-256 digest for sing-box-1.14.9-windows-amd64.zip.
// Update together with SINGBOX_RELEASE_URL when bumping the sing-box version.
const SINGBOX_RELEASE_SHA256: &str =
    "51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1";

const RU_DOMAIN_SUFFIXES: &[&str] = &[
    ".ru",
    ".рф",
    ".su",
    ".by",
    "yandex.ru",
    "yandex.net",
    "yandex.com",
    "ya.ru",
    "yastatic.net",
    "vk.com",
    "vk.ru",
    "vkvideo.ru",
    "userapi.com",
    "mail.ru",
    "gosuslugi.ru",
    "sberbank.ru",
    "sber.ru",
    "tbank.ru",
    "tinkoff.ru",
    "alfabank.ru",
    "vtb.ru",
    "gazprombank.ru",
    "raiffeisen.ru",
    "ozon.ru",
    "wildberries.ru",
    "wb.ru",
    "avito.ru",
    "kinopoisk.ru",
    "okko.tv",
    "ivi.ru",
    "wink.ru",
    "rutube.ru",
    "mos.ru",
    "nalog.ru",
    "rzd.ru",
    "hh.ru",
    "habr.com",
    "dns-shop.ru",
    "citilink.ru",
    "mvideo.ru",
    "megamarket.ru",
    "cdek.ru",
    "pochta.ru",
    "2gis.ru",
    "mts.ru",
    "beeline.ru",
    "megafon.ru",
    "tele2.ru",
    "t2.ru",
    "rostelecom.ru",
    "rt.ru",
    "kaspersky.ru",
    "gismeteo.ru",
    "dzen.ru",
    "ok.ru",
    "pikabu.ru",
    "dtf.ru",
    "vc.ru",
    "rbc.ru",
    "auto.ru",
    "cian.ru",
    "domclick.ru",
    "boosty.to",
    "donationalerts.com",
    // Major RU service CDN & API domains
    "wbstatic.net",
    "ozone.ru",
    "vk-cdn.net",
    "vkuser.net",
    "mycdn.me",
    "yandexcloud.net",
    "sbercloud.ru",
    "tinkoff.com",
    "t-static.ru",
    "alfacdn.net",
    "avito.st",
    "2gis.com",
    "kinopoisk.net",
    "okcdn.ru",
    "rutubelist.ru",
];

pub fn find_singbox_exe() -> Option<PathBuf> {
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let candidate = dir.join("sing-box.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let data_candidate = AppConfig::data_dir().join("sing-box.exe");
    if data_candidate.is_file() {
        return Some(data_candidate);
    }
    if let Ok(cwd) = std::env::current_dir() {
        let candidate = cwd.join("sing-box.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn get_singbox_version() -> Option<String> {
    let exe = find_singbox_exe()?;
    let out = output_hidden_command(&exe, |cmd| {
        cmd.arg("version");
    })
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first_line = text.lines().next()?.trim().to_string();
    Some(first_line)
}

static TUN_STACK_CACHE: Mutex<Option<(PathBuf, Option<std::time::SystemTime>, bool)>> =
    Mutex::new(None);

fn singbox_uses_legacy_tun_stack() -> bool {
    let Some(exe) = find_singbox_exe() else {
        return true;
    };
    let mtime = std::fs::metadata(&exe).and_then(|m| m.modified()).ok();
    if let Ok(cache) = TUN_STACK_CACHE.lock() {
        if let Some((ref p, cached_m, legacy)) = *cache {
            if p == &exe && cached_m == mtime {
                return legacy;
            }
        }
    }
    let legacy = match get_singbox_version() {
        Some(ver) => ver
            .split_whitespace()
            .find_map(|tok| {
                let mut parts = tok.trim_start_matches('v').split('.');
                let maj = parts.next()?.parse::<u32>().ok()?;
                let min = parts.next()?.parse::<u32>().ok()?;
                // sing-box 1.15+ deprecated `stack` in favor of sing-tun's native stack
                Some(maj < 1 || (maj == 1 && min < 15))
            })
            .unwrap_or(true),
        None => true,
    };
    if let Ok(mut cache) = TUN_STACK_CACHE.lock() {
        *cache = Some((exe, mtime, legacy));
    }
    legacy
}

fn write_json_atomic(target: &Path, content: &str) -> Result<(), String> {
    mono_core::win::atomic_write(target, content.as_bytes()).map_err(|e| e.to_string())
}

fn verify_file_sha256(path: &std::path::Path, expected_hex: &str) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    use std::io::Read;

    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("Не удалось открыть архив для проверки SHA-256: {}", e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Ошибка чтения архива при проверке SHA-256: {}", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut actual_hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut actual_hex, "{:02x}", b);
    }
    let expected = expected_hex.trim();
    if actual_hex.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(format!(
            "Несовпадение SHA-256 архива sing-box (ожидалось {}, получено {})",
            expected, actual_hex
        ))
    }
}

fn verify_or_remove_downloaded_archive(
    path: &std::path::Path,
    expected_hex: &str,
) -> Result<(), String> {
    match verify_file_sha256(path, expected_hex) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(path);
            Err(e)
        }
    }
}

pub fn download_singbox() -> Result<PathBuf, String> {
    let dir = AppConfig::data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let zip_path = dir.join("sing-box-download.zip");
    let extract_dir = dir.join("_singbox_extract");

    // Ensure temp artifacts are always removed even on early errors
    struct TempCleanup {
        zip: PathBuf,
        dir: PathBuf,
    }
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
            let _ = std::fs::remove_file(&self.zip);
        }
    }
    let _cleanup = TempCleanup {
        zip: zip_path.clone(),
        dir: extract_dir.clone(),
    };

    // Update in-place next to monovpn.exe if an existing sing-box.exe lives there and is writable;
    // otherwise install into %LOCALAPPDATA%\monovpn\sing-box.exe.
    let target_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("sing-box.exe")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| dir.join("sing-box.exe"));

    const MAX_CORE_ZIP_BYTES: u64 = 128 * 1024 * 1024;
    // Per-operation connect/read timeouts (no global total timeout that aborts slow downloads)
    let agent = crate::parser::build_download_agent(15, 30)?;
    let mut downloaded: u64 = 0;
    let mut expected_total: Option<u64> = None;
    let mut last_err = String::new();

    for attempt in 0..4u32 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(attempt as u64 * 2));
        }
        let mut req = agent
            .get(SINGBOX_RELEASE_URL)
            .set("User-Agent", concat!("monovpn/", env!("CARGO_PKG_VERSION")));
        if downloaded > 0 {
            req = req.set("Range", &format!("bytes={}-", downloaded));
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(416, _)) => {
                // Range invalid (e.g. partial file stale/complete on CDN); restart cleanly from byte 0
                let _ = std::fs::remove_file(&zip_path);
                downloaded = 0;
                expected_total = None;
                last_err = format!("Сброс докачки sing-box (HTTP 416, попытка {}/4)", attempt + 1);
                append_app_log(&last_err);
                continue;
            }
            Err(e) => {
                last_err = format!("Ошибка загрузки sing-box (попытка {}/4): {}", attempt + 1, e);
                append_app_log(&last_err);
                continue;
            }
        };

        let status = resp.status();
        let cl = resp
            .header("Content-Length")
            .and_then(|v| v.trim().parse::<u64>().ok());

        let append_mode = if status == 206 && downloaded > 0 {
            if expected_total.is_none() {
                expected_total = cl.map(|rem| downloaded.saturating_add(rem));
            }
            true
        } else {
            downloaded = 0;
            expected_total = cl;
            false
        };

        if let Some(tot) = expected_total {
            if tot > MAX_CORE_ZIP_BYTES {
                return Err("Архив sing-box превышает лимит 128 МБ".to_string());
            }
        }

        let mut file_opts = std::fs::OpenOptions::new();
        file_opts.create(true).write(true);
        if append_mode {
            file_opts.append(true);
        } else {
            file_opts.truncate(true);
        }
        let mut file = file_opts.open(&zip_path).map_err(|e| e.to_string())?;
        let remaining_cap = MAX_CORE_ZIP_BYTES.saturating_sub(downloaded).saturating_add(1);
        let mut reader = std::io::Read::take(resp.into_reader(), remaining_cap);
        match std::io::copy(&mut reader, &mut file) {
            Ok(n) => {
                downloaded = downloaded.saturating_add(n);
                let _ = file.sync_all();
                drop(file);
                if downloaded > MAX_CORE_ZIP_BYTES {
                    return Err("Архив sing-box превышает лимит 128 МБ".to_string());
                }
                match expected_total {
                    Some(tot) if downloaded < tot => {
                        last_err = format!(
                            "Архив sing-box загружен не полностью ({} из {} байт)",
                            downloaded, tot
                        );
                        append_app_log(&last_err);
                        continue;
                    }
                    _ if downloaded == 0 => {
                        last_err = "Получен пустой ответ при загрузке sing-box".to_string();
                        continue;
                    }
                    _ => match verify_or_remove_downloaded_archive(&zip_path, SINGBOX_RELEASE_SHA256) {
                        Ok(()) => {
                            last_err.clear();
                            break;
                        }
                        Err(e) => {
                            // Corrupted file deleted; reset Range state so next retry downloads cleanly
                            downloaded = 0;
                            expected_total = None;
                            last_err = format!("{} (попытка {}/4)", e, attempt + 1);
                            append_app_log(&last_err);
                            continue;
                        }
                    },
                }
            }
            Err(e) => {
                let _ = file.sync_all();
                drop(file);
                // Keep bytes written so far on disk so next attempt can resume via Range
                if let Ok(meta) = std::fs::metadata(&zip_path) {
                    downloaded = meta.len();
                }
                last_err = format!(
                    "Обрыв загрузки sing-box на {} байтах (попытка {}/4): {}",
                    downloaded,
                    attempt + 1,
                    e
                );
                append_app_log(&last_err);
            }
        }
    }

    if !last_err.is_empty() {
        return Err(last_err);
    }

    if extract_dir.exists() {
        let _ = std::fs::remove_dir_all(&extract_dir);
    }

    let zip_escaped = zip_path.to_string_lossy().replace('\'', "''");
    let extract_escaped = extract_dir.to_string_lossy().replace('\'', "''");
    let ps_cmd = format!(
        "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
        zip_escaped, extract_escaped
    );
    let out = output_hidden_command("powershell.exe", |cmd| {
        cmd.args(["-NoProfile", "-Command", &ps_cmd]);
    })
    .map_err(|e| e.to_string())?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("Ошибка распаковки: {}", err.trim()));
    }

    let found = find_file_recursive(&extract_dir, "sing-box.exe")
        .ok_or_else(|| "sing-box.exe не найден в архиве".to_string())?;

    // Guard against Zip-Slip path traversal
    let extract_canon = std::fs::canonicalize(&extract_dir).map_err(|e| e.to_string())?;
    let found_canon = std::fs::canonicalize(&found).map_err(|e| e.to_string())?;
    if !found_canon.starts_with(&extract_canon) {
        return Err("Небезопасный путь внутри архива sing-box".to_string());
    }

    // Attempt atomic replacement in target_exe; fall back to data_dir if exe_dir is read-only
    let final_target = match atomic_replace_binary(&found_canon, &target_exe) {
        Ok(()) => target_exe,
        Err(first_err) if target_exe != dir.join("sing-box.exe") => {
            let fallback = dir.join("sing-box.exe");
            atomic_replace_binary(&found_canon, &fallback)
                .map_err(|e2| format!("{} (fallback: {})", first_err, e2))?;
            fallback
        }
        Err(e) => return Err(e),
    };
    Ok(final_target)
}

fn atomic_replace_binary(src: &PathBuf, dst: &PathBuf) -> Result<(), String> {
    let parent = dst
        .parent()
        .ok_or_else(|| "Некорректный путь назначения sing-box.exe".to_string())?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let staged = parent.join("sing-box.exe.new");
    let backup = parent.join("sing-box.exe.bak");
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_file(&backup);

    std::fs::copy(src, &staged).map_err(|e| format!("Не удалось записать sing-box.exe.new: {}", e))?;

    let had_old = dst.exists();
    if had_old {
        if let Err(e) = std::fs::rename(dst, &backup) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!(
                "sing-box.exe занят или защищён от записи (отключите VPN и повторите): {}",
                e
            ));
        }
    }

    if let Err(e) = std::fs::rename(&staged, dst) {
        if had_old {
            let _ = std::fs::rename(&backup, dst);
        }
        let _ = std::fs::remove_file(&staged);
        return Err(format!("Не удалось заменить sing-box.exe: {}", e));
    }

    if had_old {
        let _ = std::fs::remove_file(&backup);
    }
    Ok(())
}

fn find_file_recursive(dir: &PathBuf, name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, name) {
                return Some(found);
            }
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case(name))
            .unwrap_or(false)
        {
            return Some(path);
        }
    }
    None
}

fn parse_dns_server_json(
    tag: &str,
    spec: &str,
    detour: Option<&str>,
    domain_resolver: Option<&str>,
) -> Option<(Value, bool)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }

    let mut obj = Map::new();
    obj.insert("tag".into(), Value::String(tag.to_string()));
    let host_str: String;

    if trimmed.contains("://") {
        let u = url::Url::parse(trimmed).ok()?;
        let scheme = u.scheme().to_lowercase();
        let host = u
            .host_str()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if host.is_empty() {
            return None;
        }
        host_str = host.clone();
        match scheme.as_str() {
            "udp" | "tcp" | "tls" => {
                obj.insert("type".into(), Value::String(scheme));
                obj.insert("server".into(), Value::String(host));
                if let Some(p) = u.port() {
                    obj.insert("server_port".into(), Value::Number(p.into()));
                }
            }
            "https" => {
                obj.insert("type".into(), Value::String("https".into()));
                obj.insert("server".into(), Value::String(host));
                if let Some(p) = u.port() {
                    obj.insert("server_port".into(), Value::Number(p.into()));
                }
                let path = u.path();
                if !path.is_empty() && path != "/" {
                    obj.insert("path".into(), Value::String(path.to_string()));
                }
            }
            _ => return None,
        }
    } else if let Ok(ip) = trimmed.trim_matches(['[', ']']).parse::<IpAddr>() {
        host_str = ip.to_string();
        obj.insert("type".into(), Value::String("udp".into()));
        obj.insert("server".into(), Value::String(host_str.clone()));
    } else if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        host_str = sock.ip().to_string();
        obj.insert("type".into(), Value::String("udp".into()));
        obj.insert("server".into(), Value::String(host_str.clone()));
        obj.insert("server_port".into(), Value::Number(sock.port().into()));
    } else if let Ok(u) = url::Url::parse(&format!("udp://{}", trimmed)) {
        let host = u
            .host_str()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if host.is_empty() {
            return None;
        }
        host_str = host.clone();
        obj.insert("type".into(), Value::String("udp".into()));
        obj.insert("server".into(), Value::String(host));
        if let Some(p) = u.port() {
            obj.insert("server_port".into(), Value::Number(p.into()));
        }
    } else {
        return None;
    }

    let is_domain = host_str.parse::<IpAddr>().is_err();
    if is_domain {
        if let Some(dr) = domain_resolver {
            obj.insert("domain_resolver".into(), Value::String(dr.to_string()));
        }
    }
    if let Some(d) = detour {
        obj.insert("detour".into(), Value::String(d.to_string()));
    }
    Some((Value::Object(obj), is_domain))
}

pub fn is_valid_dns_spec(spec: &str) -> bool {
    parse_dns_server_json("test", spec, None, None).is_some()
}

fn escape_regex_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Builds a case-insensitive Go RE2 `process_path_regex` for Windows paths, because sing-box
/// v1.14 `process_name` matching is case-sensitive against `QueryFullProcessImageName`.
fn process_name_to_path_regex(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(['\\', '/']) {
        format!("(?i)^{}$", escape_regex_literal(trimmed))
    } else {
        format!(r"(?i)(^|[\\/]){}$", escape_regex_literal(trimmed))
    }
}

pub fn build_singbox_config(config: &AppConfig, server: &ServerNode) -> Value {
    let settings = &config.settings;

    let mut proxy_outbound = server.outbound_json.clone();
    if let Some(obj) = proxy_outbound.as_object_mut() {
        obj.insert("tag".into(), Value::String("proxy".into()));
        // Keep long-lived tunnel connections alive across home router / CGNAT idle timeouts
        obj.entry("tcp_keep_alive".to_string())
            .or_insert_with(|| Value::String("30s".into()));
        obj.entry("tcp_keep_alive_interval".to_string())
            .or_insert_with(|| Value::String("10s".into()));
    }

    let has_custom_private_proxy = settings.custom_rules.iter().any(|r| {
        r.enabled && r.target == RuleTarget::IpCidr && r.action == RuleAction::Proxy
    });

    // Inbounds
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": settings.mixed_port
    })];
    if settings.mode == VpnMode::Tun {
        // Always exclude loopback/link-local/multicast so local apps (including ::1 services)
        // and LAN discovery never traverse Wintun; exclude RFC1918 unless user routes private CIDRs to Proxy.
        let mut exclude_addrs = vec![
            "127.0.0.0/8",
            "::1/128",
            "169.254.0.0/16",
            "fe80::/10",
            "224.0.0.0/4",
            "ff00::/8",
            "255.255.255.255/32",
        ];
        if !has_custom_private_proxy {
            exclude_addrs.extend(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]);
        }

        let mut tun_obj = Map::new();
        tun_obj.insert("type".into(), Value::String("tun".into()));
        tun_obj.insert("tag".into(), Value::String("tun-in".into()));
        tun_obj.insert("interface_name".into(), Value::String("monovpn-tun".into()));
        // Dual-stack TUN address prevents sing-tun strict_route from installing a blanket
        // block-all-IPv6 WFP filter (which would block ::1 loopback), while stopping IPv6 bypass.
        tun_obj.insert(
            "address".into(),
            json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"]),
        );
        tun_obj.insert("mtu".into(), Value::Number(1400u32.into()));
        tun_obj.insert("auto_route".into(), Value::Bool(true));
        tun_obj.insert("strict_route".into(), Value::Bool(settings.strict_route));
        tun_obj.insert("route_exclude_address".into(), json!(exclude_addrs));
        if singbox_uses_legacy_tun_stack() {
            tun_obj.insert("stack".into(), Value::String("mixed".into()));
        }
        inbounds.push(Value::Object(tun_obj));
    }

    // DNS servers & rules (sing-box 1.14 schema)
    let dns_final = match settings.routing_preset {
        RoutingPreset::CustomOnly => "dns-direct",
        _ => "dns-remote",
    };

    let mut dns_rules: Vec<Value> = Vec::new();

    // Custom DNS rules first (so custom Proxy rules take precedence over BypassRuAndLan RU suffixes)
    for rule in &settings.custom_rules {
        if !rule.enabled || rule.value.trim().is_empty() {
            continue;
        }
        let val = rule.value.trim();
        if rule.action == RuleAction::Block {
            match rule.target {
                RuleTarget::DomainSuffix => dns_rules.push(json!({
                    "domain_suffix": [val],
                    "action": "reject"
                })),
                RuleTarget::DomainKeyword => dns_rules.push(json!({
                    "domain_keyword": [val],
                    "action": "reject"
                })),
                RuleTarget::ProcessName => dns_rules.push(json!({
                    "process_path_regex": [process_name_to_path_regex(val)],
                    "action": "reject"
                })),
                _ => {}
            }
            continue;
        }
        let server_tag = match rule.action {
            RuleAction::Direct => "dns-direct",
            RuleAction::Proxy
                if matches!(
                    settings.routing_preset,
                    RoutingPreset::BypassRuAndLan | RoutingPreset::CustomOnly
                ) =>
            {
                "dns-remote"
            }
            _ => continue,
        };
        match rule.target {
            RuleTarget::DomainSuffix => dns_rules.push(json!({
                "domain_suffix": [val],
                "server": server_tag
            })),
            RuleTarget::DomainKeyword => dns_rules.push(json!({
                "domain_keyword": [val],
                "server": server_tag
            })),
            RuleTarget::ProcessName => dns_rules.push(json!({
                "process_path_regex": [process_name_to_path_regex(val)],
                "server": server_tag
            })),
            RuleTarget::IpCidr => {}
        }
    }

    if settings.routing_preset == RoutingPreset::BypassRuAndLan {
        let ru_suffixes: Vec<Value> = RU_DOMAIN_SUFFIXES
            .iter()
            .map(|s| Value::String((*s).to_string()))
            .collect();
        dns_rules.push(json!({
            "domain_suffix": ru_suffixes,
            "server": "dns-direct"
        }));
    }

    // Route rules: sniff -> hijack-dns -> loopback direct -> app bypass -> custom rules -> private LAN -> RU -> final
    let mut bypass_procs = vec!["sing-box.exe".to_string(), "monovpn.exe".to_string()];
    if let Ok(cur) = std::env::current_exe() {
        if let Some(fname) = cur.file_name().and_then(|s| s.to_str()) {
            if !bypass_procs.iter().any(|p| p.eq_ignore_ascii_case(fname)) {
                bypass_procs.push(fname.to_string());
            }
        }
    }
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_cidr": ["127.0.0.0/8", "::1/128"], "outbound": "direct" }),
        json!({ "process_name": bypass_procs, "outbound": "direct" }),
    ];

    for rule in &settings.custom_rules {
        if !rule.enabled || rule.value.trim().is_empty() {
            continue;
        }
        let val = rule.value.trim();
        let mut obj = Map::new();
        match rule.target {
            RuleTarget::DomainSuffix => {
                obj.insert("domain_suffix".into(), json!([val]));
            }
            RuleTarget::DomainKeyword => {
                obj.insert("domain_keyword".into(), json!([val]));
            }
            RuleTarget::ProcessName => {
                obj.insert(
                    "process_path_regex".into(),
                    json!([process_name_to_path_regex(val)]),
                );
            }
            RuleTarget::IpCidr => {
                if !is_valid_ip_cidr(val) {
                    continue;
                }
                obj.insert("ip_cidr".into(), json!([val]));
            }
        }
        match rule.action {
            RuleAction::Proxy => {
                obj.insert("outbound".into(), Value::String("proxy".into()));
            }
            RuleAction::Direct => {
                obj.insert("outbound".into(), Value::String("direct".into()));
            }
            RuleAction::Block => {
                obj.insert("action".into(), Value::String("reject".into()));
            }
        }
        route_rules.push(Value::Object(obj));
    }

    route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));

    if settings.routing_preset == RoutingPreset::BypassRuAndLan {
        let suffixes: Vec<Value> = RU_DOMAIN_SUFFIXES
            .iter()
            .map(|s| Value::String((*s).to_string()))
            .collect();
        route_rules.push(json!({
            "domain_suffix": suffixes,
            "outbound": "direct"
        }));
    }

    let route_final = match settings.routing_preset {
        RoutingPreset::CustomOnly => "direct",
        _ => "proxy",
    };

    // sing-box 1.14 requires an explicit `domain_resolver` on any DNS server whose address is a domain name
    let (dns_direct_obj, direct_is_domain) =
        parse_dns_server_json("dns-direct", &settings.direct_dns, None, Some("dns-bootstrap"))
            .unwrap_or_else(|| {
                (
                    json!({
                        "tag": "dns-direct",
                        "type": "udp",
                        "server": "77.88.8.8"
                    }),
                    false,
                )
            });

    let remote_resolver = if direct_is_domain {
        "dns-bootstrap"
    } else {
        "dns-direct"
    };
    let (dns_remote_obj, _) = parse_dns_server_json(
        "dns-remote",
        &settings.remote_dns,
        Some("proxy"),
        Some(remote_resolver),
    )
    .unwrap_or_else(|| {
        (
            json!({
                "tag": "dns-remote",
                "type": "tls",
                "server": "1.1.1.1",
                "detour": "proxy"
            }),
            false,
        )
    });

    let mut dns_servers = vec![dns_remote_obj, dns_direct_obj];
    if direct_is_domain {
        dns_servers.push(json!({
            "tag": "dns-bootstrap",
            "type": "udp",
            "server": "77.88.8.8"
        }));
    }

    json!({
        "log": {
            "level": if settings.debug_log { "debug" } else { "info" },
            "timestamp": true
        },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": dns_final,
            "strategy": "ipv4_only",
            "reverse_mapping": true,
            "timeout": "5s"
        },
        "inbounds": inbounds,
        "outbounds": [
            proxy_outbound,
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": {
            "auto_detect_interface": true,
            "find_process": true,
            "default_domain_resolver": "dns-direct",
            "rules": route_rules,
            "final": route_final
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", settings.clash_api_port)
            }
        }
    })
}

pub fn is_valid_ip_cidr(s: &str) -> bool {
    let trimmed = s.trim();
    let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
        return false;
    };
    let clean_ip = ip_part.trim().trim_matches(['[', ']']);
    let Ok(ip) = clean_ip.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_part.trim().parse::<u8>() else {
        return false;
    };
    match ip {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}

pub fn check_singbox_config(config: &AppConfig, server: &ServerNode) -> Result<(), String> {
    let exe = find_singbox_exe().ok_or_else(|| "sing-box.exe не найден".to_string())?;
    let dir = AppConfig::data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let check_path = dir.join(format!("check_config.{}.{}.json", std::process::id(), seq));
    let json_cfg = build_singbox_config(config, server);
    let raw = serde_json::to_string_pretty(&json_cfg).map_err(|e| e.to_string())?;
    std::fs::write(&check_path, raw).map_err(|e| e.to_string())?;

    let out = output_hidden_command(&exe, |cmd| {
        cmd.args(["check", "-c"]).arg(&check_path);
    })
    .map_err(|e| e.to_string())?;

    let _ = std::fs::remove_file(&check_path);

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!("{}{}", stdout.trim(), stderr.trim()))
    }
}

pub enum ControllerCmd {
    Connect,
    Disconnect,
    Reconnect,
    RefreshSubscription(String),
    RefreshAllSubscriptions,
    TestPingOne(String),
    TestPingAll,
    TestProxyDelay,
    DownloadCore,
    CheckConfig,
    Shutdown,
}

pub struct VpnController {
    pub config: Arc<Mutex<AppConfig>>,
    pub telemetry: Arc<Mutex<TelemetrySnapshot>>,
    pub stop: Arc<AtomicBool>,
    pub cmd_tx: Sender<ControllerCmd>,
    pub ui_notify: Mutex<Option<Box<dyn Fn(bool) + Send + Sync>>>,
    pub ui_toast: Mutex<Option<String>>,
    pub busy_sub_refresh: Arc<AtomicBool>,
    pub busy_ping: Arc<AtomicBool>,
    pub busy_core_download: Arc<AtomicBool>,
    pub busy_config_check: Arc<AtomicBool>,
    pub core_version_dirty: Arc<AtomicBool>,
    pub delay_test_gen: Arc<AtomicU64>,
    pub proxy_was_set: Arc<AtomicBool>,
    pub worker_done: Arc<AtomicBool>,
}

impl VpnController {
    pub fn new(initial_config: AppConfig) -> Arc<Self> {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let ctrl = Arc::new(Self {
            config: Arc::new(Mutex::new(initial_config)),
            telemetry: Arc::new(Mutex::new(TelemetrySnapshot::default())),
            stop: Arc::new(AtomicBool::new(false)),
            cmd_tx,
            ui_notify: Mutex::new(None),
            ui_toast: Mutex::new(None),
            busy_sub_refresh: Arc::new(AtomicBool::new(false)),
            busy_ping: Arc::new(AtomicBool::new(false)),
            busy_core_download: Arc::new(AtomicBool::new(false)),
            busy_config_check: Arc::new(AtomicBool::new(false)),
            core_version_dirty: Arc::new(AtomicBool::new(false)),
            delay_test_gen: Arc::new(AtomicU64::new(0)),
            proxy_was_set: Arc::new(AtomicBool::new(false)),
            worker_done: Arc::new(AtomicBool::new(false)),
        });

        let c = ctrl.clone();
        std::thread::spawn(move || worker_loop(c, cmd_rx));
        ctrl
    }

    pub fn post_toast(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.ui_toast.lock() {
            *g = Some(msg.into());
        }
        self.notify_ui();
    }

    pub fn take_toast(&self) -> Option<String> {
        self.ui_toast.lock().ok().and_then(|mut g| g.take())
    }

    pub fn set_repaint_callback(&self, cb: Box<dyn Fn(bool) + Send + Sync>) {
        if let Ok(mut guard) = self.ui_notify.lock() {
            *guard = Some(cb);
        }
    }

    pub fn notify_ui(&self) {
        if let Ok(guard) = self.ui_notify.lock() {
            if let Some(ref cb) = *guard {
                cb(false);
            }
        }
    }

    pub fn notify_state_change(&self) {
        if let Ok(guard) = self.ui_notify.lock() {
            if let Some(ref cb) = *guard {
                cb(true);
            }
        }
    }

    pub fn send(&self, cmd: ControllerCmd) {
        if self.cmd_tx.send(cmd).is_err() && !self.stop.load(Ordering::Relaxed) {
            append_app_log("Controller command channel closed unexpectedly");
        }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.cmd_tx.send(ControllerCmd::Shutdown);
        for _ in 0..40 {
            if self.worker_done.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if self.proxy_was_set.swap(false, Ordering::SeqCst) {
            let _ = set_system_proxy(false, "");
        }
    }
}

fn push_log(telemetry: &Arc<Mutex<TelemetrySnapshot>>, line: String) {
    // Persist sing-box warnings/errors/fatals to monovpn.log for post-mortem diagnosis
    if !line.starts_with("[monovpn]")
        && (line.contains("FATAL") || line.contains("ERROR") || line.contains("WARN"))
    {
        append_app_log(&format!("sing-box: {}", line));
    }
    let mut t = telemetry.lock().unwrap_or_else(|e| e.into_inner());
    if t.logs.len() >= 300 {
        t.logs.pop_front();
    }
    t.logs.push_back(line);
}

const MAX_TRACKED_DOMAINS: usize = 2000;
const PRUNE_TRACKED_DOMAINS: usize = 1500;
const MAX_TRACKED_APPS: usize = 500;
const PRUNE_TRACKED_APPS: usize = 400;
const MAX_SNAPSHOT_DOMAINS: usize = 300;
const MAX_SNAPSHOT_APPS: usize = 200;
const MAX_SNAPSHOT_CONNS: usize = 300;

#[derive(Default)]
struct TrafficAccumulator {
    last_conn_totals: HashMap<String, (u64, u64, String, String, String)>, // id -> (up, down, proc, host, outbound)
    app_totals: HashMap<String, (u64, u64)>,                                // proc -> (proxy, direct)
    domain_totals: HashMap<String, (u64, u64, String)>,                     // host -> (proxy, direct, last_outbound)
    proxy_total: u64,
    direct_total: u64,
    prev_up_total: u64,
    prev_down_total: u64,
    last_poll_at: Option<Instant>,
}

impl TrafficAccumulator {
    fn reset(&mut self) {
        self.last_conn_totals.clear();
        self.app_totals.clear();
        self.domain_totals.clear();
        self.proxy_total = 0;
        self.direct_total = 0;
        self.prev_up_total = 0;
        self.prev_down_total = 0;
        self.last_poll_at = None;
    }

    fn prune_if_needed(&mut self) {
        if self.domain_totals.len() > MAX_TRACKED_DOMAINS {
            let mut entries: Vec<(String, u64)> = self
                .domain_totals
                .iter()
                .map(|(k, (p, d, _))| (k.clone(), p.saturating_add(*d)))
                .collect();
            entries.sort_by(|a, b| b.1.cmp(&a.1));
            let keep: HashSet<String> = entries
                .into_iter()
                .take(PRUNE_TRACKED_DOMAINS)
                .map(|(k, _)| k)
                .collect();
            self.domain_totals.retain(|k, _| keep.contains(k));
        }
        if self.app_totals.len() > MAX_TRACKED_APPS {
            let mut entries: Vec<(String, u64)> = self
                .app_totals
                .iter()
                .map(|(k, (p, d))| (k.clone(), p.saturating_add(*d)))
                .collect();
            entries.sort_by(|a, b| b.1.cmp(&a.1));
            let keep: HashSet<String> = entries
                .into_iter()
                .take(PRUNE_TRACKED_APPS)
                .map(|(k, _)| k)
                .collect();
            self.app_totals.retain(|k, _| keep.contains(k));
        }
    }
}

struct RunningCore {
    child: Child,
    _job: Option<ChildJobObject>,
    clash_port: u16,
    mode: VpnMode,
}

fn kill_core(
    running: &mut Option<RunningCore>,
    telemetry: &Arc<Mutex<TelemetrySnapshot>>,
    delay_test_gen: &Arc<AtomicU64>,
    proxy_was_set: &Arc<AtomicBool>,
    acc: &mut TrafficAccumulator,
) {
    delay_test_gen.fetch_add(1, Ordering::SeqCst);
    if let Some(mut core) = running.take() {
        let clean = graceful_stop_child(&mut core.child, Duration::from_millis(2500));
        if !clean {
            append_app_log("sing-box stopped via forced kill");
        }
        if core.mode == VpnMode::SystemProxy || proxy_was_set.load(Ordering::SeqCst) {
            if let Err(e) = set_system_proxy(false, "") {
                append_app_log(&format!("Failed to disable system proxy on stop: {}", e));
            }
            proxy_was_set.store(false, Ordering::SeqCst);
        }
        if core.mode == VpnMode::Tun {
            flush_dns_cache();
        }
    }
    acc.reset();
    let mut t = telemetry.lock().unwrap_or_else(|e| e.into_inner());
    t.state = ConnectionState::Disconnected;
    t.connected_since = None;
    t.down_bps = 0;
    t.up_bps = 0;
    t.proxy_delay_ms = None;
    t.proxy_delay_error = None;
    t.proxy_delay_detail = None;
    t.proxy_delay_testing = false;
    t.active_connections.clear();
    t.speed_history.clear();
    for _ in 0..60 {
        t.speed_history.push_back((0, 0));
    }
}

fn wait_for_clash_api_ready(clash_port: u16, agent: &ureq::Agent) -> bool {
    let url = format!("http://127.0.0.1:{}/version", clash_port);
    agent.get(&url).call().is_ok()
}

/// Spawns `sing-box.exe run -c <runtime_path>` with explicit stdio (`stdin=null`, `stdout=piped`,
/// `stderr=piped`), `CREATE_NO_WINDOW`, validated `current_dir`, structured error diagnostics, and
/// a single controlled anonymous-pipe stdin fallback if Windows returns `ERROR_INVALID_HANDLE` (6).
fn spawn_singbox_process(exe: &Path, runtime_path: &Path) -> Result<Child, String> {
    if !exe.is_file() {
        let err = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "sing-box.exe отсутствует по указанному пути",
        );
        append_app_log(&format_spawn_diagnostics(
            "validate_paths",
            &err,
            false,
            exe.parent().map(|d| d.is_dir()).unwrap_or(false),
            CREATE_NO_WINDOW,
            "stdin=null,stdout=piped,stderr=piped",
        ));
        return Err(format!("Не удалось запустить sing-box (validate_paths): {}", err));
    }
    if !runtime_path.is_file() {
        let err = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "runtime_config.json не найден",
        );
        append_app_log(&format_spawn_diagnostics(
            "validate_paths",
            &err,
            true,
            exe.parent().map(|d| d.is_dir()).unwrap_or(false),
            CREATE_NO_WINDOW,
            "stdin=null,stdout=piped,stderr=piped",
        ));
        return Err(format!("Не удалось запустить sing-box (validate_paths): {}", err));
    }

    let work_dir = fallback_working_dir(exe.parent());
    let work_dir_exists = work_dir.as_ref().map(|d| d.is_dir()).unwrap_or(false);

    let mut cmd = new_hidden_command(exe);
    cmd.args(["run", "-c"])
        .arg(runtime_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(ref wd) = work_dir {
        cmd.current_dir(wd);
    }

    match cmd.spawn() {
        Ok(child) => Ok(child),
        Err(e) => {
            append_app_log(&format_spawn_diagnostics(
                "spawn",
                &e,
                exe.is_file(),
                work_dir_exists,
                CREATE_NO_WINDOW,
                "stdin=null,stdout=piped,stderr=piped",
            ));

            if e.raw_os_error() == Some(6) {
                if let Err(nul_err) = nul_device_openable() {
                    append_app_log(&format!(
                        "sing-box launch stage=open_nul failed: \\\\.\\NUL os_err={}",
                        nul_err
                    ));
                }
                match create_eof_stdin_stdio() {
                    Ok(eof_stdin) => {
                        let mut fb = new_hidden_command(exe);
                        fb.args(["run", "-c"])
                            .arg(runtime_path)
                            .stdin(eof_stdin)
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                        if let Some(ref wd) = work_dir {
                            fb.current_dir(wd);
                        }
                        match fb.spawn() {
                            Ok(child) => {
                                append_app_log(
                                    "sing-box spawn recovered via anonymous-pipe stdin fallback after os error 6",
                                );
                                return Ok(child);
                            }
                            Err(e2) => {
                                append_app_log(&format_spawn_diagnostics(
                                    "spawn_pipe_fallback",
                                    &e2,
                                    exe.is_file(),
                                    work_dir_exists,
                                    CREATE_NO_WINDOW,
                                    "stdin=anon_pipe_eof,stdout=piped,stderr=piped",
                                ));
                                return Err(format!(
                                    "Не удалось запустить sing-box (spawn_pipe_fallback): {}",
                                    e2
                                ));
                            }
                        }
                    }
                    Err(pipe_err) => {
                        append_app_log(&format_spawn_diagnostics(
                            "open_nul",
                            &pipe_err,
                            exe.is_file(),
                            work_dir_exists,
                            CREATE_NO_WINDOW,
                            "stdin=anon_pipe_eof,stdout=piped,stderr=piped",
                        ));
                        return Err(format!("Не удалось запустить sing-box (open_nul): {}", e));
                    }
                }
            }

            Err(format!("Не удалось запустить sing-box: {}", e))
        }
    }
}

fn start_core(
    ctrl: &Arc<VpnController>,
    running: &mut Option<RunningCore>,
    acc: &mut TrafficAccumulator,
) {
    kill_core(
        running,
        &ctrl.telemetry,
        &ctrl.delay_test_gen,
        &ctrl.proxy_was_set,
        acc,
    );

    if ctrl.stop.load(Ordering::Relaxed) {
        return;
    }

    let cfg = match ctrl.config.lock() {
        Ok(g) => g.clone(),
        Err(_) => return,
    };

    let Some(server) = cfg.selected_server().cloned() else {
        if let Ok(mut t) = ctrl.telemetry.lock() {
            t.state = ConnectionState::Error("Сначала выберите сервер".to_string());
        }
        ctrl.notify_state_change();
        return;
    };

    if cfg.settings.mode == VpnMode::Tun && !is_elevated() {
        if let Ok(mut t) = ctrl.telemetry.lock() {
            t.state = ConnectionState::Error(
                "Для режима TUN требуются права администратора (или переключитесь на Системный прокси)".to_string(),
            );
        }
        ctrl.notify_state_change();
        return;
    }

    let Some(exe) = find_singbox_exe() else {
        if let Ok(mut t) = ctrl.telemetry.lock() {
            t.state = ConnectionState::Error(
                "Не найден sing-box.exe. Скачайте ядро в Настройках.".to_string(),
            );
        }
        ctrl.notify_state_change();
        return;
    };

    if let Ok(mut t) = ctrl.telemetry.lock() {
        t.state = ConnectionState::Connecting;
        t.active_server_name = server.name.clone();
        t.active_mode = cfg.settings.mode;
        t.session_down = 0;
        t.session_up = 0;
        t.proxy_bytes_total = 0;
        t.direct_bytes_total = 0;
        t.proxy_delay_ms = None;
        t.proxy_delay_error = None;
        t.proxy_delay_detail = None;
        t.proxy_delay_testing = false;
        t.app_stats.clear();
        t.domain_stats.clear();
        t.active_connections.clear();
    }
    ctrl.notify_state_change();

    let dir = AppConfig::data_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        append_app_log(&format!("Failed to create runtime config dir: {}", e));
    }
    let runtime_path = AppConfig::runtime_config_file();
    let sb_json = build_singbox_config(&cfg, &server);
    match serde_json::to_string_pretty(&sb_json) {
        Ok(s) => {
            if let Err(e) = write_json_atomic(&runtime_path, &s) {
                append_app_log(&format!("Failed to write runtime_config.json: {}", e));
                let mut t = ctrl.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                t.state = ConnectionState::Error(format!("Ошибка записи конфига: {}", e));
                drop(t);
                ctrl.notify_state_change();
                return;
            }
        }
        Err(e) => {
            let mut t = ctrl.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            t.state = ConnectionState::Error(format!("Ошибка JSON: {}", e));
            drop(t);
            ctrl.notify_state_change();
            return;
        }
    }

    // Clear any leftover local SystemProxy registry entry before starting TUN mode
    if cfg.settings.mode == VpnMode::Tun {
        clear_stale_local_system_proxy(cfg.settings.mixed_port);
    }

    push_log(
        &ctrl.telemetry,
        format!(
            "[monovpn] Запуск sing-box: {} ({})",
            server.name,
            cfg.settings.mode.label()
        ),
    );

    if ctrl.stop.load(Ordering::Relaxed) {
        return;
    }

    kill_stale_singbox(Some(exe.as_path()), &runtime_path);
    for _ in 0..3 {
        if ctrl.stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if ctrl.stop.load(Ordering::Relaxed) {
        return;
    }

    append_app_log(&format!(
        "Starting sing-box: {} ({:?}, strict_route={}, preset={:?})",
        server.name, cfg.settings.mode, cfg.settings.strict_route, cfg.settings.routing_preset
    ));

    match spawn_singbox_process(&exe, &runtime_path) {
        Ok(mut child) => {
            let job = ChildJobObject::new();
            if let Some(ref j) = job {
                let _ = j.assign(child.as_raw_handle() as isize);
            }
            let stdout_handle = child.stdout.take().map(|stdout| {
                let tel = ctrl.telemetry.clone();
                std::thread::spawn(move || {
                    let reader = BufReader::new(stdout);
                    for line in reader.lines().map_while(Result::ok) {
                        push_log(&tel, line);
                    }
                })
            });
            let stderr_handle = child.stderr.take().map(|stderr| {
                let tel = ctrl.telemetry.clone();
                std::thread::spawn(move || {
                    let reader = BufReader::new(stderr);
                    for line in reader.lines().map_while(Result::ok) {
                        push_log(&tel, line);
                    }
                })
            });

            // Wait up to 2.5s for Clash API readiness while watching for immediate startup crashes
            let probe_agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_millis(250))
                .build();
            let mut api_ready = false;
            for tick in 0..50 {
                if ctrl.stop.load(Ordering::Relaxed) {
                    graceful_stop_child(&mut child, Duration::from_millis(1500));
                    return;
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let _ = child.wait();
                        if let Some(h) = stderr_handle {
                            let _ = h.join();
                        }
                        if let Some(h) = stdout_handle {
                            let _ = h.join();
                        }
                        let last_err = ctrl
                            .telemetry
                            .lock()
                            .ok()
                            .and_then(|t| {
                                t.logs
                                    .iter()
                                    .rev()
                                    .find(|l| !l.starts_with("[monovpn]"))
                                    .or_else(|| t.logs.back())
                                    .cloned()
                            })
                            .unwrap_or_else(|| format!("Код выхода {}", status));
                        append_app_log(&format!("sing-box exited early ({}): {}", status, last_err));
                        let mut t = ctrl.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                        t.state = ConnectionState::Error(last_err);
                        drop(t);
                        ctrl.notify_state_change();
                        return;
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
                if tick >= 3 && tick % 2 == 1 && wait_for_clash_api_ready(cfg.settings.clash_api_port, &probe_agent) {
                    api_ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }

            if !api_ready {
                append_app_log(&format!(
                    "sing-box Clash API (127.0.0.1:{}) did not respond within 2.5s; continuing with watchdog",
                    cfg.settings.clash_api_port
                ));
            }

            if ctrl.stop.load(Ordering::Relaxed) {
                graceful_stop_child(&mut child, Duration::from_millis(1500));
                return;
            }

            if cfg.settings.mode == VpnMode::SystemProxy {
                let addr = format!("127.0.0.1:{}", cfg.settings.mixed_port);
                match set_system_proxy(true, &addr) {
                    Ok(()) => ctrl.proxy_was_set.store(true, Ordering::SeqCst),
                    Err(e) => {
                        append_app_log(&format!("Failed to enable system proxy: {}", e));
                        graceful_stop_child(&mut child, Duration::from_millis(1500));
                        let mut t = ctrl.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                        t.state = ConnectionState::Error(format!("Ошибка системного прокси: {}", e));
                        drop(t);
                        ctrl.notify_state_change();
                        return;
                    }
                }
            } else {
                flush_dns_cache();
            }

            *running = Some(RunningCore {
                child,
                _job: job,
                clash_port: cfg.settings.clash_api_port,
                mode: cfg.settings.mode,
            });

            let gen = ctrl.delay_test_gen.fetch_add(1, Ordering::SeqCst) + 1;
            if let Ok(mut t) = ctrl.telemetry.lock() {
                t.state = ConnectionState::Connected;
                t.connected_since = Some(Instant::now());
                t.proxy_delay_ms = None;
                t.proxy_delay_error = None;
                t.proxy_delay_detail = None;
                t.proxy_delay_testing = true;
            }
            ctrl.notify_state_change();

            let c_delay = ctrl.clone();
            let clash_port = cfg.settings.clash_api_port;
            std::thread::spawn(move || {
                for _ in 0..9 {
                    if c_delay.stop.load(Ordering::Relaxed)
                        || c_delay.delay_test_gen.load(Ordering::SeqCst) != gen
                    {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if c_delay.stop.load(Ordering::Relaxed)
                    || c_delay.delay_test_gen.load(Ordering::SeqCst) != gen
                {
                    return;
                }
                check_proxy_delay(&c_delay, clash_port, gen);
            });
        }
        Err(msg) => {
            if let Ok(mut t) = ctrl.telemetry.lock() {
                t.state = ConnectionState::Error(msg);
            }
            ctrl.notify_state_change();
        }
    }
}

fn poll_clash_api(
    ctrl: &Arc<VpnController>,
    agent: &ureq::Agent,
    clash_port: u16,
    acc: &mut TrafficAccumulator,
) {
    let url = format!("http://127.0.0.1:{}/connections", clash_port);
    let resp = match agent.get(&url).call() {
        Ok(r) => r,
        Err(_) => return,
    };
    let val: Value = match resp.into_json() {
        Ok(v) => v,
        Err(_) => return,
    };

    let total_up = val.get("uploadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
    let total_down = val
        .get("downloadTotal")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let now = Instant::now();
    let (up_bps, down_bps) = if let Some(prev_at) = acc.last_poll_at {
        let dt = now.saturating_duration_since(prev_at).as_secs_f64().max(0.25);
        let d_up = total_up.saturating_sub(acc.prev_up_total) as f64 / dt;
        let d_down = total_down.saturating_sub(acc.prev_down_total) as f64 / dt;
        (d_up.round() as u64, d_down.round() as u64)
    } else {
        (0, 0)
    };
    acc.prev_up_total = total_up;
    acc.prev_down_total = total_down;
    acc.last_poll_at = Some(now);

    let mut active_list = Vec::new();
    let mut active_app_counts: HashMap<String, usize> = HashMap::new();
    let mut seen_ids = HashSet::new();

    if let Some(conns) = val.get("connections").and_then(|c| c.as_array()) {
        for c in conns {
            let id = c
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if id.is_empty() {
                continue;
            }
            seen_ids.insert(id.clone());

            let up = c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
            let down = c.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
            let meta = c.get("metadata").unwrap_or(&Value::Null);

            let proc_path = meta
                .get("processPath")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let process = std::path::Path::new(proc_path)
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Система")
                .to_string();

            let host_raw = meta.get("host").and_then(|v| v.as_str()).unwrap_or("");
            let dest_ip = meta
                .get("destinationIP")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let dest_port = meta
                .get("destinationPort")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let network = meta
                .get("network")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .to_uppercase();

            let host = if !host_raw.is_empty() {
                host_raw.to_string()
            } else if !dest_ip.is_empty() {
                dest_ip.clone()
            } else {
                "unknown".to_string()
            };

            let chains = c.get("chains").and_then(|v| v.as_array());
            let outbound = chains
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .unwrap_or("proxy")
                .to_lowercase();

            let rule = c
                .get("rule")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            *active_app_counts.entry(process.clone()).or_insert(0) += 1;

            let prev = acc.last_conn_totals.get(&id);
            let (prev_up, prev_down) = prev.map(|p| (p.0, p.1)).unwrap_or((0, 0));
            let delta = up.saturating_sub(prev_up) + down.saturating_sub(prev_down);

            let is_direct = outbound == "direct";
            if delta > 0 {
                if is_direct {
                    acc.direct_total = acc.direct_total.saturating_add(delta);
                } else {
                    acc.proxy_total = acc.proxy_total.saturating_add(delta);
                }
                let app_entry = acc.app_totals.entry(process.clone()).or_insert((0, 0));
                if is_direct {
                    app_entry.1 = app_entry.1.saturating_add(delta);
                } else {
                    app_entry.0 = app_entry.0.saturating_add(delta);
                }
                let dom_entry = acc
                    .domain_totals
                    .entry(host.clone())
                    .or_insert((0, 0, outbound.clone()));
                if is_direct {
                    dom_entry.1 = dom_entry.1.saturating_add(delta);
                } else {
                    dom_entry.0 = dom_entry.0.saturating_add(delta);
                }
                dom_entry.2 = outbound.clone();
            } else {
                acc.app_totals.entry(process.clone()).or_insert((0, 0));
                acc.domain_totals
                    .entry(host.clone())
                    .or_insert((0, 0, outbound.clone()));
            }

            acc.last_conn_totals
                .insert(id.clone(), (up, down, process.clone(), host.clone(), outbound.clone()));

            active_list.push(ActiveConnection {
                id,
                process,
                host,
                destination_ip: dest_ip,
                destination_port: dest_port,
                network,
                outbound,
                rule,
                upload: up,
                download: down,
            });
        }
    }

    // Prune closed connections and cap long-running session maps to avoid unbounded memory growth
    acc.last_conn_totals.retain(|id, _| seen_ids.contains(id));
    acc.prune_if_needed();

    let mut app_stats: Vec<AppTrafficStat> = acc
        .app_totals
        .iter()
        .map(|(exe, &(proxy_b, direct_b))| AppTrafficStat {
            exe_name: exe.clone(),
            proxy_bytes: proxy_b,
            direct_bytes: direct_b,
            active_conns: *active_app_counts.get(exe).unwrap_or(&0),
        })
        .collect();
    app_stats.sort_by(|a, b| b.total().cmp(&a.total()));
    app_stats.truncate(MAX_SNAPSHOT_APPS);

    let mut domain_stats: Vec<DomainTrafficStat> = acc
        .domain_totals
        .iter()
        .map(|(host, (proxy_b, direct_b, last_out))| DomainTrafficStat {
            host: host.clone(),
            proxy_bytes: *proxy_b,
            direct_bytes: *direct_b,
            last_outbound: last_out.clone(),
        })
        .collect();
    domain_stats.sort_by(|a, b| b.total().cmp(&a.total()));
    domain_stats.truncate(MAX_SNAPSHOT_DOMAINS);

    active_list.sort_by(|a, b| (b.download + b.upload).cmp(&(a.download + a.upload)));
    active_list.truncate(MAX_SNAPSHOT_CONNS);

    if let Ok(mut t) = ctrl.telemetry.lock() {
        t.down_bps = down_bps;
        t.up_bps = up_bps;
        t.session_down = total_down;
        t.session_up = total_up;
        t.proxy_bytes_total = acc.proxy_total;
        t.direct_bytes_total = acc.direct_total;
        if t.speed_history.len() >= 60 {
            t.speed_history.pop_front();
        }
        t.speed_history.push_back((down_bps, up_bps));
        t.active_connections = active_list;
        t.app_stats = app_stats;
        t.domain_stats = domain_stats;
    }
    ctrl.notify_ui();
}

fn refresh_subscriptions(ctrl: &Arc<VpnController>, target_sub_id: Option<String>) {
    if ctrl
        .busy_sub_refresh
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let c = ctrl.clone();
    std::thread::spawn(move || {
        let device = get_device_hwid();
        let subs: Vec<(String, String, bool)> = c
            .config
            .lock()
            .map(|cfg| {
                cfg.subscriptions
                    .iter()
                    .filter(|s| {
                        target_sub_id
                            .as_ref()
                            .map(|id| &s.id == id)
                            .unwrap_or(true)
                    })
                    .map(|s| (s.id.clone(), s.url.clone(), s.send_hwid))
                    .collect()
            })
            .unwrap_or_default();

        let mut loaded_any = false;
        for (sub_id, url, send_hwid) in subs {
            if c.stop.load(Ordering::Relaxed) {
                break;
            }
            let mut res = fetch_subscription(&url, send_hwid, &device, Some(sub_id.clone()));
            // If direct fetch failed while VPN is active (e.g. provider domain blocked by ISP),
            // fall back through our local mixed proxy inbound.
            if res.is_err() {
                let proxy_fallback = {
                    let is_conn = c
                        .telemetry
                        .lock()
                        .map(|t| matches!(t.state, ConnectionState::Connected))
                        .unwrap_or(false);
                    if is_conn {
                        c.config
                            .lock()
                            .ok()
                            .map(|cfg| format!("http://127.0.0.1:{}", cfg.settings.mixed_port))
                    } else {
                        None
                    }
                };
                if let Some(purl) = proxy_fallback {
                    if let Ok(via_proxy) = fetch_subscription_via_proxy(
                        &url,
                        send_hwid,
                        &device,
                        Some(sub_id.clone()),
                        Some(&purl),
                    ) {
                        res = Ok(via_proxy);
                    }
                }
            }
            if let Ok(mut cfg) = c.config.lock() {
                // Ignore refresh results if the user deleted this subscription while fetch was in flight
                if !cfg.subscriptions.iter().any(|s| s.id == sub_id) {
                    continue;
                }
                match res {
                    Ok(fetched) => {
                        let now_ts = chrono::Utc::now().timestamp();
                        if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                            if let Some(title) = fetched.title {
                                sub.name = title;
                            }
                            sub.last_updated = Some(now_ts);
                            sub.upload_bytes = fetched.upload_bytes;
                            sub.download_bytes = fetched.download_bytes;
                            sub.total_bytes = fetched.total_bytes;
                            sub.expire_timestamp = fetched.expire_timestamp;
                            if let Some(h) = fetched.update_interval_hours {
                                sub.update_interval_hours = h.max(1);
                            }
                            sub.last_error = None;
                            sub.hwid_warning = fetched.hwid_warning.clone();
                        }

                        if !fetched.nodes.is_empty() {
                            loaded_any = true;
                            // Preserve favorite/ping state by matching raw_uri first, then (name, server, port)
                            let prev_by_uri: HashMap<String, (bool, Option<u32>, bool)> = cfg
                                .servers
                                .iter()
                                .filter(|s| {
                                    s.subscription_id.as_deref() == Some(&sub_id)
                                        && !s.raw_uri.is_empty()
                                })
                                .map(|s| (s.raw_uri.clone(), (s.favorite, s.ping_ms, s.ping_failed)))
                                .collect();
                            let prev_meta: HashMap<(String, String, u16), (bool, Option<u32>, bool)> =
                                cfg.servers
                                    .iter()
                                    .filter(|s| s.subscription_id.as_deref() == Some(&sub_id))
                                    .map(|s| {
                                        (
                                            (s.name.clone(), s.server.clone(), s.port),
                                            (s.favorite, s.ping_ms, s.ping_failed),
                                        )
                                    })
                                    .collect();

                            let old_selected_uri = cfg
                                .selected_server()
                                .filter(|s| {
                                    s.subscription_id.as_deref() == Some(&sub_id)
                                        && !s.raw_uri.is_empty()
                                })
                                .map(|s| s.raw_uri.clone());
                            let old_selected_key = cfg
                                .selected_server()
                                .filter(|s| s.subscription_id.as_deref() == Some(&sub_id))
                                .map(|s| (s.name.clone(), s.server.clone(), s.port));

                            cfg.servers
                                .retain(|s| s.subscription_id.as_deref() != Some(&sub_id));

                            let mut seen_uris = HashSet::new();
                            let mut new_selected_id = None;
                            for mut node in fetched.nodes {
                                if !node.raw_uri.is_empty() && !seen_uris.insert(node.raw_uri.clone())
                                {
                                    continue;
                                }
                                let key = (node.name.clone(), node.server.clone(), node.port);
                                if let Some(&(fav, ping, failed)) = (!node.raw_uri.is_empty())
                                    .then(|| prev_by_uri.get(&node.raw_uri))
                                    .flatten()
                                    .or_else(|| prev_meta.get(&key))
                                {
                                    node.favorite = fav;
                                    node.ping_ms = ping;
                                    node.ping_failed = failed;
                                }
                                if old_selected_uri.as_deref() == Some(node.raw_uri.as_str())
                                    && !node.raw_uri.is_empty()
                                    || (new_selected_id.is_none()
                                        && old_selected_key.as_ref() == Some(&key))
                                {
                                    new_selected_id = Some(node.id.clone());
                                }
                                cfg.servers.push(node);
                            }

                            if let Some(nid) = new_selected_id {
                                cfg.selected_server_id = Some(nid);
                            } else if cfg.selected_server().is_none() {
                                cfg.selected_server_id = cfg.servers.first().map(|s| s.id.clone());
                            }
                        }
                        cfg.save();
                    }
                    Err(err) => {
                        if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                            sub.last_error = Some(err);
                        }
                        cfg.save();
                    }
                }
            }
            c.notify_ui();
        }

        c.busy_sub_refresh.store(false, Ordering::SeqCst);
        c.notify_ui();
        if loaded_any && !c.stop.load(Ordering::Relaxed) {
            run_ping_tests(&c, None);
        }
    });
}

fn format_proxy_delay_error(err: &ureq::Error) -> (String, String) {
    let detail = err.to_string();
    let short = match err {
        ureq::Error::Status(504, _) => "таймаут".to_string(),
        ureq::Error::Status(503, _) => "сервис недоступен (503)".to_string(),
        ureq::Error::Status(502, _) => "ошибка шлюза (502)".to_string(),
        ureq::Error::Status(code, _) => format!("HTTP {}", code),
        ureq::Error::Transport(_) => "таймаут / нет ответа".to_string(),
    };
    (short, detail)
}

fn check_proxy_delay(ctrl: &Arc<VpnController>, clash_port: u16, gen: u64) {
    let url = format!(
        "http://127.0.0.1:{}/proxies/proxy/delay?timeout=5000&url=https://www.gstatic.com/generate_204",
        clash_port
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(6))
        .build();
    match agent.get(&url).call() {
        Ok(resp) => {
            if ctrl.delay_test_gen.load(Ordering::SeqCst) != gen {
                return;
            }
            if let Ok(val) = resp.into_json::<Value>() {
                if let Some(ms) = val.get("delay").and_then(|v| v.as_u64()) {
                    if let Ok(mut t) = ctrl.telemetry.lock() {
                        if ctrl.delay_test_gen.load(Ordering::SeqCst) == gen {
                            t.proxy_delay_ms = Some(ms as u32);
                            t.proxy_delay_error = None;
                            t.proxy_delay_detail = None;
                            t.proxy_delay_testing = false;
                        }
                    }
                    ctrl.notify_ui();
                    return;
                }
            }
            let detail = "Clash API вернул ответ без поля delay".to_string();
            append_app_log(&format!("Proxy delay test failed: {}", detail));
            push_log(
                &ctrl.telemetry,
                format!("[monovpn] VPN-тест не удался: {}", detail),
            );
            if let Ok(mut t) = ctrl.telemetry.lock() {
                if ctrl.delay_test_gen.load(Ordering::SeqCst) == gen {
                    t.proxy_delay_ms = None;
                    t.proxy_delay_error = Some("нет ответа".to_string());
                    t.proxy_delay_detail = Some(detail);
                    t.proxy_delay_testing = false;
                }
            }
        }
        Err(e) => {
            if ctrl.delay_test_gen.load(Ordering::SeqCst) != gen {
                return;
            }
            let (short, detail) = format_proxy_delay_error(&e);
            append_app_log(&format!("Proxy delay test failed ({}): {}", short, detail));
            push_log(
                &ctrl.telemetry,
                format!("[monovpn] VPN-тест не удался ({}): {}", short, detail),
            );
            if let Ok(mut t) = ctrl.telemetry.lock() {
                if ctrl.delay_test_gen.load(Ordering::SeqCst) == gen {
                    t.proxy_delay_ms = None;
                    t.proxy_delay_error = Some(short);
                    t.proxy_delay_detail = Some(detail);
                    t.proxy_delay_testing = false;
                }
            }
        }
    }
    ctrl.notify_ui();
}

fn try_tcp_connect(host: &str, port: u16, timeout_ms: u64) -> Option<u32> {
    let clean = host.trim().trim_matches(['[', ']']);
    let mut addrs: Vec<SocketAddr> = (clean, port).to_socket_addrs().ok()?.collect();
    if addrs.is_empty() {
        return None;
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
    let addr = addrs[0];
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).ok()?;
    Some((start.elapsed().as_millis() as u32).max(1))
}

fn measure_tcp_ping(host: &str, port: u16, protocol: &str) -> Option<u32> {
    if let Some(ms) = try_tcp_connect(host, port, 2000) {
        return Some(ms);
    }
    // QUIC-only protocols (HY2/TUIC) may have no TCP listener on their port; fallback to TCP 443/80 for RTT
    if protocol.eq_ignore_ascii_case("HY2") || protocol.eq_ignore_ascii_case("TUIC") {
        if port != 443 {
            if let Some(ms) = try_tcp_connect(host, 443, 1500) {
                return Some(ms);
            }
        }
        if let Some(ms) = try_tcp_connect(host, 80, 1500) {
            return Some(ms);
        }
    }
    None
}

fn run_ping_tests(ctrl: &Arc<VpnController>, target_id: Option<String>) {
    if ctrl
        .busy_ping
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let c = ctrl.clone();
    std::thread::spawn(move || {
        let targets: Vec<(String, String, u16, String)> = c
            .config
            .lock()
            .map(|cfg| {
                cfg.servers
                    .iter()
                    .filter(|s| target_id.as_ref().map(|id| &s.id == id).unwrap_or(true))
                    .map(|s| (s.id.clone(), s.server.clone(), s.port, s.protocol.clone()))
                    .collect()
            })
            .unwrap_or_default();

        for chunk in targets.chunks(16) {
            if c.stop.load(Ordering::Relaxed) {
                break;
            }
            let mut handles = Vec::new();
            for (id, host, port, proto) in chunk.iter().cloned() {
                let c_inner = c.clone();
                handles.push(std::thread::spawn(move || {
                    let ping = measure_tcp_ping(&host, port, &proto);
                    if let Ok(mut cfg) = c_inner.config.lock() {
                        if let Some(srv) = cfg.servers.iter_mut().find(|s| s.id == id) {
                            srv.ping_ms = ping;
                            srv.ping_failed = ping.is_none();
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
            c.notify_ui();
        }

        if let Ok(cfg) = c.config.lock() {
            cfg.save();
        }
        c.busy_ping.store(false, Ordering::SeqCst);
        c.notify_ui();
    });
}

fn worker_loop(ctrl: Arc<VpnController>, cmd_rx: Receiver<ControllerCmd>) {
    // Ensure any unexpected panic in the controller thread cleans up system proxy and surfaces Error in UI
    struct WorkerPanicGuard {
        ctrl: Arc<VpnController>,
    }
    impl Drop for WorkerPanicGuard {
        fn drop(&mut self) {
            if std::thread::panicking() {
                emergency_reset_system_proxy();
                append_app_log("CRITICAL: VpnController worker_loop panicked");
                let mut t = self
                    .ctrl
                    .telemetry
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                t.state = ConnectionState::Error("Внутренняя ошибка контроллера VPN".to_string());
                t.connected_since = None;
                drop(t);
                self.ctrl.worker_done.store(true, Ordering::SeqCst);
                self.ctrl.notify_state_change();
            }
        }
    }
    let _panic_guard = WorkerPanicGuard { ctrl: ctrl.clone() };
    let _net_monitor = NetworkRouteMonitor::start();

    let mut running: Option<RunningCore> = None;
    let mut acc = TrafficAccumulator::default();
    let clash_agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(800))
        .build();
    let watchdog_agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(1500))
        .build();
    let mut deferred_cmds: VecDeque<ControllerCmd> = VecDeque::new();
    let mut last_poll = Instant::now() - Duration::from_secs(2);
    let mut last_sub_check = Instant::now();
    let mut connected_at: Option<Instant> = None;
    let mut last_start_at: Option<Instant> = None;
    let mut want_connected = false;
    let mut consecutive_restarts: u32 = 0;
    let mut consecutive_clash_failures: u32 = 0;
    let mut last_power_seq = power_resume_seq();
    let mut last_net_seq = network_change_seq();
    let mut pending_net_reconnect: Option<(Instant, &'static str)> = None;
    let mut net_retry_count: u32 = 0;

    const BACKOFF_SECS: [u64; 6] = [3, 6, 12, 25, 45, 60];

    while !ctrl.stop.load(Ordering::Relaxed) {
        // Drain channel into deferred_cmds first so redundant Connect/Reconnect bursts coalesce
        while let Ok(c) = cmd_rx.try_recv() {
            deferred_cmds.push_back(c);
        }
        while let Some(cmd) = deferred_cmds.pop_front() {
            // Coalesce consecutive Connect/Reconnect commands if a newer lifecycle command is queued
            if matches!(cmd, ControllerCmd::Connect | ControllerCmd::Reconnect)
                && deferred_cmds.iter().any(|next| {
                    matches!(
                        next,
                        ControllerCmd::Connect
                            | ControllerCmd::Reconnect
                            | ControllerCmd::Disconnect
                            | ControllerCmd::Shutdown
                    )
                })
            {
                continue;
            }
            match cmd {
                ControllerCmd::Connect => {
                    want_connected = true;
                    consecutive_restarts = 0;
                    consecutive_clash_failures = 0;
                    pending_net_reconnect = None;
                    start_core(&ctrl, &mut running, &mut acc);
                    let now = Instant::now();
                    last_start_at = Some(now);
                    connected_at = running.as_ref().map(|_| now);
                    if running.is_none() {
                        want_connected = false;
                    }
                }
                ControllerCmd::Disconnect => {
                    want_connected = false;
                    consecutive_restarts = 0;
                    consecutive_clash_failures = 0;
                    pending_net_reconnect = None;
                    connected_at = None;
                    kill_core(
                        &mut running,
                        &ctrl.telemetry,
                        &ctrl.delay_test_gen,
                        &ctrl.proxy_was_set,
                        &mut acc,
                    );
                    push_log(&ctrl.telemetry, "[monovpn] Отключено".to_string());
                    ctrl.notify_state_change();
                }
                ControllerCmd::Reconnect => {
                    if running.is_some() || want_connected {
                        want_connected = true;
                        consecutive_restarts = 0;
                        consecutive_clash_failures = 0;
                        pending_net_reconnect = None;
                        start_core(&ctrl, &mut running, &mut acc);
                        let now = Instant::now();
                        last_start_at = Some(now);
                        connected_at = running.as_ref().map(|_| now);
                        if running.is_none() {
                            want_connected = false;
                        }
                    }
                }
                ControllerCmd::RefreshSubscription(sub_id) => {
                    refresh_subscriptions(&ctrl, Some(sub_id));
                }
                ControllerCmd::RefreshAllSubscriptions => {
                    refresh_subscriptions(&ctrl, None);
                }
                ControllerCmd::TestPingOne(id) => {
                    run_ping_tests(&ctrl, Some(id));
                }
                ControllerCmd::TestPingAll => {
                    run_ping_tests(&ctrl, None);
                }
                ControllerCmd::TestProxyDelay => {
                    if let Some(ref core) = running {
                        let gen = ctrl.delay_test_gen.fetch_add(1, Ordering::SeqCst) + 1;
                        if let Ok(mut t) = ctrl.telemetry.lock() {
                            t.proxy_delay_ms = None;
                            t.proxy_delay_error = None;
                            t.proxy_delay_detail = None;
                            t.proxy_delay_testing = true;
                        }
                        ctrl.notify_ui();
                        let c2 = ctrl.clone();
                        let clash_port = core.clash_port;
                        std::thread::spawn(move || check_proxy_delay(&c2, clash_port, gen));
                    }
                }
                ControllerCmd::DownloadCore => {
                    if running.is_some() {
                        let msg = "Отключите VPN перед обновлением ядра sing-box".to_string();
                        push_log(&ctrl.telemetry, format!("[monovpn] {}", msg));
                        ctrl.post_toast(msg);
                    } else if ctrl
                        .busy_core_download
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        let c2 = ctrl.clone();
                        std::thread::spawn(move || {
                            match download_singbox() {
                                Ok(p) => {
                                    push_log(
                                        &c2.telemetry,
                                        format!("[monovpn] sing-box загружен: {}", p.display()),
                                    );
                                    c2.core_version_dirty.store(true, Ordering::SeqCst);
                                }
                                Err(e) => {
                                    push_log(
                                        &c2.telemetry,
                                        format!("[monovpn] Ошибка загрузки ядра: {}", e),
                                    );
                                    c2.post_toast(format!("Ошибка загрузки ядра: {}", e));
                                }
                            }
                            c2.busy_core_download.store(false, Ordering::SeqCst);
                            c2.notify_ui();
                        });
                    }
                }
                ControllerCmd::CheckConfig => {
                    if ctrl
                        .busy_config_check
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        let cfg_snap = ctrl.config.lock().ok().map(|c| c.clone());
                        let c2 = ctrl.clone();
                        std::thread::spawn(move || {
                            let msg = match cfg_snap.and_then(|c| {
                                c.selected_server()
                                    .cloned()
                                    .map(|s| check_singbox_config(&c, &s))
                            }) {
                                Some(Ok(())) => "Конфиг sing-box корректен".to_string(),
                                Some(Err(e)) => format!("Ошибка конфига: {}", e),
                                None => "Сначала выберите сервер".to_string(),
                            };
                            c2.busy_config_check.store(false, Ordering::SeqCst);
                            c2.post_toast(msg);
                        });
                    }
                }
                ControllerCmd::Shutdown => {
                    kill_core(
                        &mut running,
                        &ctrl.telemetry,
                        &ctrl.delay_test_gen,
                        &ctrl.proxy_was_set,
                        &mut acc,
                    );
                    ctrl.worker_done.store(true, Ordering::SeqCst);
                    return;
                }
            }
        }

        // React to Windows sleep/wake (WM_POWERBROADCAST) and physical default-route changes (NotifyRouteChange2)
        let cur_power = power_resume_seq();
        if cur_power != last_power_seq {
            last_power_seq = cur_power;
            if want_connected {
                net_retry_count = 0;
                consecutive_clash_failures = 0;
                pending_net_reconnect =
                    Some((Instant::now() + Duration::from_millis(2500), "выход из сна"));
            }
        }
        let cur_net = network_change_seq();
        if cur_net != last_net_seq {
            last_net_seq = cur_net;
            let outside_startup_grace = last_start_at
                .map(|t| t.elapsed() >= Duration::from_secs(5))
                .unwrap_or(true);
            if want_connected && outside_startup_grace {
                net_retry_count = 0;
                consecutive_clash_failures = 0;
                pending_net_reconnect =
                    Some((Instant::now() + Duration::from_millis(2500), "смена сети"));
            }
        }
        if let Some((due_at, reason)) = pending_net_reconnect {
            if Instant::now() >= due_at {
                pending_net_reconnect = None;
                if want_connected && !ctrl.stop.load(Ordering::Relaxed) {
                    let msg = format!(
                        "[monovpn] Обнаружено событие ({}): переподключение ядра...",
                        reason
                    );
                    append_app_log(&msg);
                    push_log(&ctrl.telemetry, msg);
                    consecutive_restarts = 0;
                    consecutive_clash_failures = 0;
                    start_core(&ctrl, &mut running, &mut acc);
                    let now = Instant::now();
                    last_start_at = Some(now);
                    connected_at = running.as_ref().map(|_| now);
                    if running.is_some() {
                        net_retry_count = 0;
                    } else if net_retry_count < 3 {
                        // Wi-Fi/DHCP may still be coming up after sleep; retry transiently
                        net_retry_count += 1;
                        let delay = 5u64 * (1u64 << (net_retry_count - 1));
                        pending_net_reconnect = Some((
                            Instant::now() + Duration::from_secs(delay),
                            "повтор после смены сети",
                        ));
                    }
                }
            }
        }

        // Reset auto-reconnect counter once connection stays healthy for 30s
        if let Some(t0) = connected_at {
            if t0.elapsed() >= Duration::from_secs(30) {
                consecutive_restarts = 0;
            }
        }

        // Check if child exited unexpectedly (with exponential backoff up to 60s, cancellable via Disconnect)
        if let Some(ref mut core) = running {
            if let Ok(Some(status)) = core.child.try_wait() {
                let mode = core.mode;
                running = None;
                connected_at = None;
                consecutive_clash_failures = 0;
                ctrl.delay_test_gen.fetch_add(1, Ordering::SeqCst);
                acc.reset();
                if mode == VpnMode::SystemProxy || ctrl.proxy_was_set.load(Ordering::SeqCst) {
                    if let Err(e) = set_system_proxy(false, "") {
                        append_app_log(&format!("Failed to reset system proxy after crash: {}", e));
                    }
                    ctrl.proxy_was_set.store(false, Ordering::SeqCst);
                }
                if mode == VpnMode::Tun {
                    flush_dns_cache();
                }

                if want_connected && !ctrl.stop.load(Ordering::Relaxed) {
                    let delay_secs =
                        BACKOFF_SECS[(consecutive_restarts as usize).min(BACKOFF_SECS.len() - 1)];
                    consecutive_restarts = consecutive_restarts.saturating_add(1);
                    let log_msg = format!(
                        "[monovpn] Неожиданное завершение ядра ({}), переподключение через {}с (попытка {})...",
                        status, delay_secs, consecutive_restarts
                    );
                    append_app_log(&log_msg);
                    push_log(&ctrl.telemetry, log_msg);
                    if let Ok(mut t) = ctrl.telemetry.lock() {
                        t.state = ConnectionState::Connecting;
                        t.connected_since = None;
                        t.down_bps = 0;
                        t.up_bps = 0;
                        t.proxy_delay_ms = None;
                        t.proxy_delay_error = None;
                        t.proxy_delay_detail = None;
                        t.proxy_delay_testing = false;
                        t.active_connections.clear();
                    }
                    ctrl.notify_state_change();

                    let mut reconnect_cancelled = false;
                    let deadline = Instant::now() + Duration::from_secs(delay_secs);
                    while Instant::now() < deadline && !ctrl.stop.load(Ordering::Relaxed) {
                        let rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(100));
                        match cmd_rx.recv_timeout(rem) {
                            Ok(ControllerCmd::Disconnect) => {
                                reconnect_cancelled = true;
                                want_connected = false;
                                consecutive_restarts = 0;
                                if let Ok(mut t) = ctrl.telemetry.lock() {
                                    t.state = ConnectionState::Disconnected;
                                    t.connected_since = None;
                                }
                                push_log(&ctrl.telemetry, "[monovpn] Отключено".to_string());
                                ctrl.notify_state_change();
                                break;
                            }
                            Ok(ControllerCmd::Shutdown) => {
                                kill_core(
                                    &mut running,
                                    &ctrl.telemetry,
                                    &ctrl.delay_test_gen,
                                    &ctrl.proxy_was_set,
                                    &mut acc,
                                );
                                ctrl.worker_done.store(true, Ordering::SeqCst);
                                return;
                            }
                            Ok(ControllerCmd::Connect | ControllerCmd::Reconnect) => {
                                consecutive_restarts = 0;
                                break;
                            }
                            Ok(other) => deferred_cmds.push_back(other),
                            Err(RecvTimeoutError::Timeout) => {}
                            Err(RecvTimeoutError::Disconnected) => {
                                reconnect_cancelled = true;
                                break;
                            }
                        }
                    }

                    if !reconnect_cancelled && want_connected && !ctrl.stop.load(Ordering::Relaxed) {
                        start_core(&ctrl, &mut running, &mut acc);
                        let now = Instant::now();
                        last_start_at = Some(now);
                        connected_at = running.as_ref().map(|_| now);
                    }
                } else {
                    let mut t = ctrl.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    let msg = t
                        .logs
                        .iter()
                        .rev()
                        .find(|l| !l.starts_with("[monovpn]"))
                        .or_else(|| t.logs.back())
                        .cloned()
                        .unwrap_or_else(|| format!("sing-box завершился ({})", status));
                    append_app_log(&format!("sing-box stopped with error: {}", msg));
                    t.state = ConnectionState::Error(msg);
                    t.connected_since = None;
                    t.down_bps = 0;
                    t.up_bps = 0;
                    t.proxy_delay_ms = None;
                    t.proxy_delay_error = None;
                    t.proxy_delay_detail = None;
                    t.proxy_delay_testing = false;
                    t.active_connections.clear();
                    drop(t);
                    ctrl.notify_state_change();
                }
            }
        }

        // Background subscription auto-refresh every 10 minutes
        if last_sub_check.elapsed() >= Duration::from_secs(600) {
            last_sub_check = Instant::now();
            if !ctrl.busy_sub_refresh.load(Ordering::Relaxed) {
                let now_ts = chrono::Utc::now().timestamp();
                let due = ctrl
                    .config
                    .lock()
                    .map(|cfg| {
                        cfg.subscriptions.iter().any(|s| {
                            let interval = (s.update_interval_hours.max(1) as i64) * 3600;
                            match s.last_updated {
                                Some(ts) => now_ts.saturating_sub(ts) >= interval,
                                None => true,
                            }
                        })
                    })
                    .unwrap_or(false);
                if due {
                    refresh_subscriptions(&ctrl, None);
                }
            }
        }

        // Watchdog (lightweight GET /version, 1.5s timeout, 8 failures) + telemetry polling every 1s.
        // Skipped while a sleep/network debounce reconnect is pending so wake-up doesn't race.
        const WATCHDOG_FAILURE_THRESHOLD: u32 = 8;
        if pending_net_reconnect.is_none() && last_poll.elapsed() >= Duration::from_secs(1) {
            last_poll = Instant::now();
            if let Some(clash_port) = running.as_ref().map(|c| c.clash_port) {
                if wait_for_clash_api_ready(clash_port, &watchdog_agent) {
                    consecutive_clash_failures = 0;
                    poll_clash_api(&ctrl, &clash_agent, clash_port, &mut acc);
                } else {
                    consecutive_clash_failures = consecutive_clash_failures.saturating_add(1);
                    if consecutive_clash_failures == 4 {
                        append_app_log(&format!(
                            "Clash API /version (127.0.0.1:{}) unresponsive ({} checks)",
                            clash_port, consecutive_clash_failures
                        ));
                    } else if consecutive_clash_failures >= WATCHDOG_FAILURE_THRESHOLD
                        && want_connected
                    {
                        // Re-check child exit before restarting as hung: if sing-box exited during
                        // the probe, fall back to the standard crash-backoff branch (logs exit code).
                        let exited = running
                            .as_mut()
                            .and_then(|c| c.child.try_wait().ok().flatten())
                            .is_some();
                        if exited {
                            consecutive_clash_failures = 0;
                            continue;
                        }
                        let msg = format!(
                            "[monovpn] Ядро sing-box не отвечает на Clash API /version ({} проверок подряд), перезапуск...",
                            consecutive_clash_failures
                        );
                        append_app_log(&msg);
                        push_log(&ctrl.telemetry, msg);
                        consecutive_clash_failures = 0;
                        start_core(&ctrl, &mut running, &mut acc);
                        let now = Instant::now();
                        last_start_at = Some(now);
                        connected_at = running.as_ref().map(|_| now);
                        if running.is_none() {
                            pending_net_reconnect = Some((
                                Instant::now() + Duration::from_secs(5),
                                "повтор после зависания Clash API",
                            ));
                        }
                    }
                }
            }
        }

        std::thread::sleep(Duration::from_millis(80));
    }

    kill_core(
        &mut running,
        &ctrl.telemetry,
        &ctrl.delay_test_gen,
        &ctrl.proxy_was_set,
        &mut acc,
    );
    ctrl.worker_done.store(true, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RoutingRule;
    use crate::parser::parse_uri;

    #[test]
    fn test_singbox_configs_pass_schema_check() {
        let exe = find_singbox_exe().expect("sing-box.exe must exist for schema test");
        let srv = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=google.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&type=tcp#TestNode",
            None,
        )
        .unwrap();

        let presets = [
            RoutingPreset::Global,
            RoutingPreset::BypassRuAndLan,
            RoutingPreset::CustomOnly,
        ];
        let modes = [VpnMode::SystemProxy, VpnMode::Tun];

        let tmp_dir = std::env::temp_dir();
        for (i, mode) in modes.iter().enumerate() {
            for (j, preset) in presets.iter().enumerate() {
                let mut cfg = AppConfig::default();
                cfg.settings.mode = *mode;
                cfg.settings.routing_preset = *preset;
                cfg.settings.custom_rules.push(RoutingRule {
                    id: "r1".into(),
                    enabled: true,
                    target: RuleTarget::DomainSuffix,
                    value: "example.org".into(),
                    action: RuleAction::Direct,
                });
                cfg.settings.custom_rules.push(RoutingRule {
                    id: "r2".into(),
                    enabled: true,
                    target: RuleTarget::ProcessName,
                    value: "game.exe".into(),
                    action: RuleAction::Proxy,
                });
                cfg.settings.custom_rules.push(RoutingRule {
                    id: "r3".into(),
                    enabled: true,
                    target: RuleTarget::DomainKeyword,
                    value: "ads".into(),
                    action: RuleAction::Block,
                });
                cfg.settings.custom_rules.push(RoutingRule {
                    id: "r4".into(),
                    enabled: true,
                    target: RuleTarget::DomainSuffix,
                    value: "custom-proxy.ru".into(),
                    action: RuleAction::Proxy,
                });

                let sb = build_singbox_config(&cfg, &srv);
                if *preset == RoutingPreset::BypassRuAndLan {
                    let dns_rules = sb["dns"]["rules"].as_array().unwrap();
                    let proxy_idx = dns_rules
                        .iter()
                        .position(|r| r["server"] == "dns-remote")
                        .expect("BypassRuAndLan must include custom Proxy DNS rule");
                    let ru_idx = dns_rules
                        .iter()
                        .position(|r| {
                            r["domain_suffix"]
                                .as_array()
                                .map(|a| a.iter().any(|v| v == ".ru"))
                                .unwrap_or(false)
                        })
                        .expect("BypassRuAndLan must include RU DNS suffix rule");
                    assert!(
                        proxy_idx < ru_idx,
                        "Custom Proxy DNS rule must precede RU suffix rule"
                    );
                }
                let path = tmp_dir.join(format!("monovpn_test_cfg_{}_{}.json", i, j));
                std::fs::write(&path, serde_json::to_string_pretty(&sb).unwrap()).unwrap();

                let out = output_hidden_command(&exe, |cmd| {
                    cmd.args(["check", "-c"]).arg(&path);
                })
                .unwrap();
                let _ = std::fs::remove_file(&path);
                assert!(
                    out.status.success(),
                    "sing-box check failed for mode={:?} preset={:?}: stdout={} stderr={}",
                    mode,
                    preset,
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn test_dns_specs_and_all_protocols_pass_singbox_check() {
        let exe = find_singbox_exe().expect("sing-box.exe must exist for schema test");
        assert!(is_valid_dns_spec("1.1.1.1"));
        assert!(is_valid_dns_spec("1.1.1.1:53"));
        assert!(is_valid_dns_spec("https://1.1.1.1/dns-query"));
        assert!(is_valid_dns_spec("tls://8.8.8.8"));
        assert!(!is_valid_dns_spec(""));
        assert!(!is_valid_dns_spec("1.1.1.1 bad"));
        assert!(!is_valid_dns_spec("ftp://1.1.1.1"));

        let uris = [
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&flow=xtls-rprx-vision-udp443#Vless",
            "trojan://user:pass@1.2.3.4:443?sni=example.com#Trojan",
            "ss://YWVzLTI1Ni1nY206bXlwYXNz@1.2.3.4:8388#SS",
            "hy2://alice:secret@1.2.3.4:443?sni=example.com#HY2",
            "tuic://11111111-2222-3333-4444-555555555555:pw@1.2.3.4:443?congestion_control=#TUIC",
        ];

        let mut cfg = AppConfig::default();
        cfg.settings.mode = VpnMode::SystemProxy;
        // Domain-based DoH/DoT DNS servers must attach domain_resolver & dns-bootstrap in sing-box 1.14
        cfg.settings.remote_dns = "https://dns.google/dns-query".to_string();
        cfg.settings.direct_dns = "tls://dns.quad9.net".to_string();
        cfg.settings.custom_rules.push(RoutingRule {
            id: "r_proc".into(),
            enabled: true,
            target: RuleTarget::ProcessName,
            value: "Discord.exe".into(),
            action: RuleAction::Proxy,
        });
        cfg.settings.custom_rules.push(RoutingRule {
            id: "r_priv".into(),
            enabled: true,
            target: RuleTarget::IpCidr,
            value: "10.8.0.0/24".into(),
            action: RuleAction::Proxy,
        });

        let tmp_dir = std::env::temp_dir();
        for (idx, uri) in uris.iter().enumerate() {
            let srv = parse_uri(uri, None).unwrap();
            let sb = build_singbox_config(&cfg, &srv);
            assert_eq!(sb["dns"]["strategy"], "ipv4_only");
            assert_eq!(sb["dns"]["reverse_mapping"], true);
            assert_eq!(sb["dns"]["timeout"], "5s");
            let path = tmp_dir.join(format!("monovpn_proto_test_{}.json", idx));
            std::fs::write(&path, serde_json::to_string_pretty(&sb).unwrap()).unwrap();
            let out = output_hidden_command(&exe, |cmd| {
                cmd.args(["check", "-c"]).arg(&path);
            })
            .unwrap();
            let _ = std::fs::remove_file(&path);
            assert!(
                out.status.success(),
                "sing-box check failed for {}: stdout={} stderr={}",
                uri,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn test_graceful_stop_singbox_process() {
        let exe = find_singbox_exe().expect("sing-box.exe must exist");
        let srv = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#GracefulTest",
            None,
        )
        .unwrap();
        let mut cfg = AppConfig::default();
        cfg.settings.mode = VpnMode::SystemProxy;
        cfg.settings.mixed_port = 29080;
        cfg.settings.clash_api_port = 29090;
        let sb = build_singbox_config(&cfg, &srv);
        let cfg_path = std::env::temp_dir().join("monovpn_graceful_test.json");
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&sb).unwrap()).unwrap();

        let mut child = spawn_singbox_process(&exe, &cfg_path).expect("spawn sing-box");

        std::thread::sleep(Duration::from_millis(300));
        let _clean = graceful_stop_child(&mut child, Duration::from_millis(2000));
        let _ = std::fs::remove_file(&cfg_path);
        assert!(
            matches!(child.try_wait(), Ok(Some(_))),
            "sing-box child must be fully exited after graceful_stop_child"
        );
        // Confirm repeated try_wait() still yields Ok(Some(_)) (relied on by watchdog fallback)
        assert!(matches!(child.try_wait(), Ok(Some(_))));
    }

    #[test]
    fn test_process_name_regex_escaping_and_singbox_check() {
        assert_eq!(
            process_name_to_path_regex("telegram.exe"),
            r"(?i)(^|[\\/])telegram\.exe$"
        );
        assert_eq!(
            process_name_to_path_regex("Discord.exe"),
            r"(?i)(^|[\\/])Discord\.exe$"
        );
        assert_eq!(
            process_name_to_path_regex("my+app(1)[v2].exe"),
            r"(?i)(^|[\\/])my\+app\(1\)\[v2\]\.exe$"
        );
        assert_eq!(
            process_name_to_path_regex(r"C:\Program Files (x86)\App\foo.exe"),
            r"(?i)^C:\\Program Files \(x86\)\\App\\foo\.exe$"
        );

        let exe = find_singbox_exe().expect("sing-box.exe must exist for schema test");
        let srv = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#ProcRegexTest",
            None,
        )
        .unwrap();
        let mut cfg = AppConfig::default();
        cfg.settings.mode = VpnMode::Tun;
        cfg.settings.routing_preset = RoutingPreset::BypassRuAndLan;
        cfg.settings.custom_rules = vec![
            RoutingRule {
                id: "p1".into(),
                enabled: true,
                target: RuleTarget::ProcessName,
                value: "telegram.exe".into(),
                action: RuleAction::Proxy,
            },
            RoutingRule {
                id: "p2".into(),
                enabled: true,
                target: RuleTarget::ProcessName,
                value: "Discord.exe".into(),
                action: RuleAction::Direct,
            },
            RoutingRule {
                id: "p3".into(),
                enabled: true,
                target: RuleTarget::ProcessName,
                value: "tracker+v1.exe".into(),
                action: RuleAction::Block,
            },
        ];

        let sb = build_singbox_config(&cfg, &srv);
        let dns_rules = sb["dns"]["rules"].as_array().unwrap();
        let route_rules = sb["route"]["rules"].as_array().unwrap();

        for expected in [
            r"(?i)(^|[\\/])telegram\.exe$",
            r"(?i)(^|[\\/])Discord\.exe$",
            r"(?i)(^|[\\/])tracker\+v1\.exe$",
        ] {
            assert!(
                dns_rules.iter().any(|r| {
                    r["process_path_regex"]
                        .as_array()
                        .map(|a| a.iter().any(|v| v == expected))
                        .unwrap_or(false)
                }),
                "dns.rules missing process_path_regex {}",
                expected
            );
            assert!(
                route_rules.iter().any(|r| {
                    r["process_path_regex"]
                        .as_array()
                        .map(|a| a.iter().any(|v| v == expected))
                        .unwrap_or(false)
                }),
                "route.rules missing process_path_regex {}",
                expected
            );
        }

        let path = std::env::temp_dir().join("monovpn_proc_regex_test.json");
        std::fs::write(&path, serde_json::to_string_pretty(&sb).unwrap()).unwrap();
        let out = output_hidden_command(&exe, |cmd| {
            cmd.args(["check", "-c"]).arg(&path);
        })
        .unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(
            out.status.success(),
            "sing-box check failed for process_path_regex: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_verify_or_remove_downloaded_archive_sha256() {
        assert_eq!(SINGBOX_RELEASE_SHA256.len(), 64);
        assert!(SINGBOX_RELEASE_SHA256
            .chars()
            .all(|c| c.is_ascii_hexdigit()));

        let path = std::env::temp_dir().join(format!(
            "monovpn_sha256_test_{}.zip",
            std::process::id()
        ));
        // SHA-256("monovpn-sha256-test")
        let payload = b"monovpn-sha256-test";
        std::fs::write(&path, payload).unwrap();

        use sha2::{Digest, Sha256};
        let mut expected = String::with_capacity(64);
        for b in Sha256::digest(payload) {
            use std::fmt::Write as _;
            let _ = write!(&mut expected, "{:02x}", b);
        }

        // Valid SHA-256 (case-insensitive) succeeds and preserves file
        assert!(verify_or_remove_downloaded_archive(&path, &expected.to_uppercase()).is_ok());
        assert!(path.exists());

        // Mismatching SHA-256 returns error and deletes corrupted file from disk
        let wrong = "0".repeat(64);
        let err = verify_or_remove_downloaded_archive(&path, &wrong).unwrap_err();
        assert!(err.contains("SHA-256"), "unexpected error: {}", err);
        assert!(
            !path.exists(),
            "corrupted archive must be removed on SHA-256 mismatch"
        );
    }

    #[test]
    fn test_missing_current_dir_fallback_and_eof_pipe_stdin() {
        let fb = fallback_working_dir(Some(Path::new(r"Z:\__monovpn_nonexistent_dir_99999__")));
        assert!(
            fb.as_ref().map(|d| d.is_dir()).unwrap_or(false),
            "fallback_working_dir must return an existing directory: {:?}",
            fb
        );
        assert!(nul_device_openable().is_ok(), r"\\.\NUL should be openable");

        let exe = find_singbox_exe().expect("sing-box.exe must exist");
        let eof_stdin = create_eof_stdin_stdio().expect("create_eof_stdin_stdio must succeed");
        let out = new_hidden_command(&exe)
            .arg("version")
            .stdin(eof_stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn with anonymous-pipe EOF stdin must succeed");
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("sing-box"));
    }

    #[test]
    fn test_five_consecutive_spawn_and_graceful_stop_cycles() {
        let exe = find_singbox_exe().expect("sing-box.exe must exist");
        let srv = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#CycleTest",
            None,
        )
        .unwrap();
        let mut cfg = AppConfig::default();
        cfg.settings.mode = VpnMode::SystemProxy;
        cfg.settings.mixed_port = 29180;
        cfg.settings.clash_api_port = 29190;
        let sb = build_singbox_config(&cfg, &srv);
        let cfg_path = std::env::temp_dir().join(format!(
            "monovpn_5cycle_test_{}.json",
            std::process::id()
        ));
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&sb).unwrap()).unwrap();

        for cycle in 0..5u32 {
            let mut child = spawn_singbox_process(&exe, &cfg_path)
                .unwrap_or_else(|e| panic!("cycle {} spawn failed: {}", cycle, e));
            let job = ChildJobObject::new().expect("ChildJobObject::new must succeed");
            job.assign(child.as_raw_handle() as isize)
                .unwrap_or_else(|err| panic!("cycle {} job.assign failed: err={}", cycle, err));

            let out_h = child.stdout.take().map(|s| {
                std::thread::spawn(move || {
                    for _ in BufReader::new(s).lines().map_while(Result::ok) {}
                })
            });
            let err_h = child.stderr.take().map(|s| {
                std::thread::spawn(move || {
                    for _ in BufReader::new(s).lines().map_while(Result::ok) {}
                })
            });

            std::thread::sleep(Duration::from_millis(250));
            assert!(
                matches!(child.try_wait(), Ok(None)),
                "cycle {}: sing-box exited prematurely",
                cycle
            );

            let _clean = graceful_stop_child(&mut child, Duration::from_millis(2500));
            assert!(
                matches!(child.try_wait(), Ok(Some(_))),
                "cycle {}: sing-box must be exited after graceful_stop_child",
                cycle
            );
            if let Some(h) = out_h {
                let _ = h.join();
            }
            if let Some(h) = err_h {
                let _ = h.join();
            }
            drop(job);
        }

        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    #[ignore]
    fn test_corrupt_std_child_probe() {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::System::Console::{
            GetStdHandle, SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        use windows_sys::Win32::System::Pipes::CreatePipe;

        // 1. Under the inherited corrupted STARTF_USESTDHANDLES from CreateProcessW, verify
        //    both get_singbox_version() and spawn_singbox_process() succeed without os error 6.
        let ver = get_singbox_version().expect("get_singbox_version failed with corrupted handles");
        assert!(ver.contains("sing-box"), "unexpected version: {}", ver);

        let exe = find_singbox_exe().expect("sing-box.exe must exist");
        let srv = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#CorruptStdTest",
            None,
        )
        .unwrap();
        let mut cfg = AppConfig::default();
        cfg.settings.mode = VpnMode::SystemProxy;
        cfg.settings.mixed_port = 29280;
        cfg.settings.clash_api_port = 29290;
        let sb = build_singbox_config(&cfg, &srv);
        let cfg_path = std::env::temp_dir().join(format!(
            "monovpn_corrupt_std_{}.json",
            std::process::id()
        ));
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&sb).unwrap()).unwrap();

        let mut child = spawn_singbox_process(&exe, &cfg_path)
            .expect("spawn_singbox_process failed under corrupted STARTF_USESTDHANDLES");
        std::thread::sleep(Duration::from_millis(200));
        let _ = graceful_stop_child(&mut child, Duration::from_millis(2000));

        // 2. Also corrupt ALL THREE process std handles in-place with a closed pipe handle and
        //    verify spawn_singbox_process() still succeeds without ERROR_INVALID_HANDLE (6).
        unsafe {
            let orig_in = GetStdHandle(STD_INPUT_HANDLE);
            let orig_out = GetStdHandle(STD_OUTPUT_HANDLE);
            let orig_err = GetStdHandle(STD_ERROR_HANDLE);

            let mut r_h: HANDLE = std::ptr::null_mut();
            let mut w_h: HANDLE = std::ptr::null_mut();
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: std::ptr::null_mut(),
                bInheritHandle: 0,
            };
            assert_ne!(CreatePipe(&mut r_h, &mut w_h, &sa, 0), 0);
            CloseHandle(r_h);
            CloseHandle(w_h);

            SetStdHandle(STD_INPUT_HANDLE, r_h);
            SetStdHandle(STD_OUTPUT_HANDLE, r_h);
            SetStdHandle(STD_ERROR_HANDLE, r_h);

            let res_ver = get_singbox_version();
            let res_spawn = spawn_singbox_process(&exe, &cfg_path);

            SetStdHandle(STD_INPUT_HANDLE, orig_in);
            SetStdHandle(STD_OUTPUT_HANDLE, orig_out);
            SetStdHandle(STD_ERROR_HANDLE, orig_err);

            assert!(
                res_ver.as_deref().map(|s| s.contains("sing-box")).unwrap_or(false),
                "get_singbox_version failed with closed STD_*_HANDLE: {:?}",
                res_ver
            );
            let mut child2 = res_spawn
                .expect("spawn_singbox_process failed with closed STD_*_HANDLE");
            std::thread::sleep(Duration::from_millis(150));
            let _ = graceful_stop_child(&mut child2, Duration::from_millis(2000));
        }

        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn test_spawn_succeeds_with_corrupted_parent_std_handles() {
        use windows_sys::Win32::Foundation::{
            CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        };
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::System::Pipes::CreatePipe;
        use windows_sys::Win32::System::Threading::{
            CreateProcessW, GetExitCodeProcess, WaitForSingleObject, PROCESS_INFORMATION,
            STARTF_USESTDHANDLES, STARTUPINFOW,
        };

        let cur_exe = std::env::current_exe().expect("current_exe");
        let cmd_str = format!(
            "\"{}\" --ignored --exact singbox::tests::test_corrupt_std_child_probe",
            cur_exe.display()
        );

        let closed_handle: HANDLE = unsafe {
            let mut r_h: HANDLE = std::ptr::null_mut();
            let mut w_h: HANDLE = std::ptr::null_mut();
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: std::ptr::null_mut(),
                bInheritHandle: 0,
            };
            assert_ne!(CreatePipe(&mut r_h, &mut w_h, &sa, 0), 0);
            CloseHandle(r_h);
            CloseHandle(w_h);
            r_h
        };

        let cases: [(&str, HANDLE, HANDLE, HANDLE); 3] = [
            ("all_null", std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()),
            (
                "all_invalid_handle_value",
                INVALID_HANDLE_VALUE,
                INVALID_HANDLE_VALUE,
                INVALID_HANDLE_VALUE,
            ),
            (
                "closed_stdin_null_out_invalid_err",
                closed_handle,
                std::ptr::null_mut(),
                INVALID_HANDLE_VALUE,
            ),
        ];

        for (label, h_in, h_out, h_err) in cases {
            let mut cmd_w: Vec<u16> = cmd_str.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe {
                let mut si: STARTUPINFOW = std::mem::zeroed();
                si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdInput = h_in;
                si.hStdOutput = h_out;
                si.hStdError = h_err;

                let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
                let ok = CreateProcessW(
                    std::ptr::null(),
                    cmd_w.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    CREATE_NO_WINDOW,
                    std::ptr::null(),
                    std::ptr::null(),
                    &si,
                    &mut pi,
                );
                assert_ne!(ok, 0, "CreateProcessW failed for case {}", label);

                let wait_res = WaitForSingleObject(pi.hProcess, 20_000);
                let mut exit_code: u32 = u32::MAX;
                GetExitCodeProcess(pi.hProcess, &mut exit_code);
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);

                assert_eq!(
                    wait_res, WAIT_OBJECT_0,
                    "child test timed out for case {}",
                    label
                );
                assert_eq!(
                    exit_code, 0,
                    "child test failed (exit_code={}) for corrupted std handles case {}",
                    exit_code, label
                );
            }
        }
    }

    #[test]
    fn test_traffic_accumulator_prunes_unbounded_maps() {
        let mut acc = TrafficAccumulator::default();
        for i in 0..(MAX_TRACKED_DOMAINS + 200) {
            acc.domain_totals
                .insert(format!("d{}.example.com", i), (i as u64, 0, "proxy".into()));
        }
        for i in 0..(MAX_TRACKED_APPS + 50) {
            acc.app_totals.insert(format!("app{}.exe", i), (i as u64, 0));
        }
        acc.prune_if_needed();
        assert_eq!(acc.domain_totals.len(), PRUNE_TRACKED_DOMAINS);
        assert_eq!(acc.app_totals.len(), PRUNE_TRACKED_APPS);
    }
}
