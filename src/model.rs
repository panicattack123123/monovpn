use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static UID_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VpnMode {
    Tun,
    SystemProxy,
}

impl Default for VpnMode {
    fn default() -> Self {
        Self::Tun
    }
}

impl VpnMode {
    pub fn label(&self) -> &'static str {
        match self {
            VpnMode::Tun => "TUN",
            VpnMode::SystemProxy => "Системный прокси",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            VpnMode::Tun => "TUN",
            VpnMode::SystemProxy => "Proxy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutingPreset {
    Global,
    BypassRuAndLan,
    CustomOnly,
}

impl Default for RoutingPreset {
    fn default() -> Self {
        Self::BypassRuAndLan
    }
}

impl RoutingPreset {
    pub fn label(&self) -> &'static str {
        match self {
            RoutingPreset::Global => "Весь трафик в VPN",
            RoutingPreset::BypassRuAndLan => "РФ и локалка напрямую",
            RoutingPreset::CustomOnly => "Только свои правила",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            RoutingPreset::Global => "Все соединения, кроме локальных сетей, идут через VPN",
            RoutingPreset::BypassRuAndLan => {
                "Российские домены (.ru, .рф, банки, сервисы) и локальные IP идут напрямую"
            }
            RoutingPreset::CustomOnly => {
                "Трафик идёт напрямую, в VPN уходит только то, что указано в правилах"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleTarget {
    DomainSuffix,
    DomainKeyword,
    ProcessName,
    IpCidr,
}

impl RuleTarget {
    pub const ALL: [RuleTarget; 4] = [
        RuleTarget::DomainSuffix,
        RuleTarget::DomainKeyword,
        RuleTarget::ProcessName,
        RuleTarget::IpCidr,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            RuleTarget::DomainSuffix => "Домен",
            RuleTarget::DomainKeyword => "Ключевое слово",
            RuleTarget::ProcessName => "Процесс",
            RuleTarget::IpCidr => "IP / CIDR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
}

impl RuleAction {
    pub const ALL: [RuleAction; 3] = [RuleAction::Proxy, RuleAction::Direct, RuleAction::Block];

    pub fn label(&self) -> &'static str {
        match self {
            RuleAction::Proxy => "Proxy",
            RuleAction::Direct => "Direct",
            RuleAction::Block => "Block",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
    pub id: String,
    pub enabled: bool,
    pub target: RuleTarget,
    pub value: String,
    pub action: RuleAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerNode {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub security: String,
    pub transport: String,
    pub server: String,
    pub port: u16,
    pub raw_uri: String,
    pub outbound_json: serde_json::Value,
    pub subscription_id: Option<String>,
    pub favorite: bool,
    pub ping_ms: Option<u32>,
    #[serde(default)]
    pub ping_failed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionInfo {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub send_hwid: bool,
    pub last_updated: Option<i64>,
    #[serde(default = "default_update_hours")]
    pub update_interval_hours: u32,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_timestamp: Option<i64>,
    pub last_error: Option<String>,
    pub hwid_warning: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_update_hours() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub mode: VpnMode,
    pub auto_connect: bool,
    pub mixed_port: u16,
    pub clash_api_port: u16,
    pub remote_dns: String,
    pub direct_dns: String,
    pub routing_preset: RoutingPreset,
    pub custom_rules: Vec<RoutingRule>,
    pub hotkey_enabled: bool,
    #[serde(default = "default_true")]
    pub strict_route: bool,
    #[serde(default)]
    pub debug_log: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mode: VpnMode::Tun,
            auto_connect: true,
            mixed_port: 2080,
            clash_api_port: 19090,
            remote_dns: "tls://1.1.1.1".to_string(),
            direct_dns: "77.88.8.8".to_string(),
            routing_preset: RoutingPreset::BypassRuAndLan,
            custom_rules: Vec::new(),
            hotkey_enabled: true,
            strict_route: true,
            debug_log: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub settings: AppSettings,
    pub selected_server_id: Option<String>,
    pub subscriptions: Vec<SubscriptionInfo>,
    pub servers: Vec<ServerNode>,
    #[serde(default = "default_true")]
    pub check_updates: bool,
    #[serde(default)]
    pub skipped_update_tag: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            settings: AppSettings::default(),
            selected_server_id: None,
            subscriptions: Vec::new(),
            servers: Vec::new(),
            check_updates: true,
            skipped_update_tag: String::new(),
        }
    }
}

impl AppConfig {
    pub fn data_dir() -> PathBuf {
        let base = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        base.join("monovpn")
    }

    pub fn config_file() -> PathBuf {
        Self::data_dir().join("config.json")
    }

    pub fn runtime_config_file() -> PathBuf {
        Self::data_dir().join("runtime_config.json")
    }

    pub fn load() -> Self {
        let path = Self::config_file();
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
                match serde_json::from_str::<AppConfig>(clean) {
                    Ok(cfg) => return cfg,
                    Err(e) => {
                        crate::win_api::append_app_log(&format!(
                            "Failed to parse config.json: {}",
                            e
                        ));
                        if !clean.trim().is_empty() {
                            let bak = Self::data_dir().join("config.json.bak");
                            let bak_is_valid = std::fs::read_to_string(&bak)
                                .ok()
                                .map(|b| {
                                    let bc = b.strip_prefix('\u{FEFF}').unwrap_or(&b);
                                    serde_json::from_str::<AppConfig>(bc).is_ok()
                                })
                                .unwrap_or(false);
                            let dst = if bak_is_valid {
                                Self::data_dir().join("config.json.corrupt")
                            } else {
                                bak
                            };
                            if let Err(copy_err) = std::fs::copy(&path, &dst) {
                                crate::win_api::append_app_log(&format!(
                                    "Failed to back up corrupt config.json: {}",
                                    copy_err
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                crate::win_api::append_app_log(&format!("Failed to read config.json: {}", e));
            }
            Err(_) => {}
        }
        Self::default()
    }

    pub fn save(&self) {
        let dir = Self::data_dir();
        if let Err(e) = std::fs::create_dir_all(&dir) {
            crate::win_api::append_app_log(&format!("Failed to create config dir: {}", e));
            return;
        }
        let target = Self::config_file();
        let seq = UID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("config.{}.{}.tmp", std::process::id(), seq));
        match serde_json::to_string_pretty(self) {
            Ok(json) => {
                let written = (|| -> std::io::Result<()> {
                    let mut f = std::fs::File::create(&tmp)?;
                    f.write_all(json.as_bytes())?;
                    f.sync_all()?;
                    Ok(())
                })();
                match written {
                    Ok(()) => {
                        let mut last_err = None;
                        let mut renamed = false;
                        for attempt in 0..6u64 {
                            match std::fs::rename(&tmp, &target) {
                                Ok(()) => {
                                    renamed = true;
                                    break;
                                }
                                Err(e) => {
                                    last_err = Some(e);
                                    std::thread::sleep(Duration::from_millis(20 * (attempt + 1)));
                                }
                            }
                        }
                        if !renamed {
                            if let Some(e) = last_err {
                                crate::win_api::append_app_log(&format!(
                                    "Failed to atomically save config.json: {}",
                                    e
                                ));
                            }
                            let _ = std::fs::remove_file(&tmp);
                        }
                    }
                    Err(e) => {
                        crate::win_api::append_app_log(&format!(
                            "Failed to write temp config file: {}",
                            e
                        ));
                        let _ = std::fs::remove_file(&tmp);
                    }
                }
            }
            Err(e) => {
                crate::win_api::append_app_log(&format!("Failed to serialize config.json: {}", e));
            }
        }
    }

    pub fn selected_server(&self) -> Option<&ServerNode> {
        let id = self.selected_server_id.as_ref()?;
        self.servers.iter().find(|s| &s.id == id)
    }

    pub fn active_subscription(&self) -> Option<&SubscriptionInfo> {
        let srv = self.selected_server()?;
        let sub_id = srv.subscription_id.as_ref()?;
        self.subscriptions.iter().find(|s| &s.id == sub_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self::Disconnected
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ActiveConnection {
    pub id: String,
    pub process: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub outbound: String,
    pub rule: String,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Clone)]
pub struct AppTrafficStat {
    pub exe_name: String,
    pub proxy_bytes: u64,
    pub direct_bytes: u64,
    pub active_conns: usize,
}

impl AppTrafficStat {
    pub fn total(&self) -> u64 {
        self.proxy_bytes.saturating_add(self.direct_bytes)
    }
}

#[derive(Debug, Clone)]
pub struct DomainTrafficStat {
    pub host: String,
    pub proxy_bytes: u64,
    pub direct_bytes: u64,
    pub last_outbound: String,
}

impl DomainTrafficStat {
    pub fn total(&self) -> u64 {
        self.proxy_bytes.saturating_add(self.direct_bytes)
    }
}

#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub state: ConnectionState,
    pub connected_since: Option<Instant>,
    pub active_server_name: String,
    pub active_mode: VpnMode,
    pub down_bps: u64,
    pub up_bps: u64,
    pub session_down: u64,
    pub session_up: u64,
    pub proxy_bytes_total: u64,
    pub direct_bytes_total: u64,
    pub speed_history: VecDeque<(u64, u64)>,
    pub proxy_delay_ms: Option<u32>,
    pub proxy_delay_error: Option<String>,
    pub proxy_delay_detail: Option<String>,
    pub proxy_delay_testing: bool,
    pub active_connections: Vec<ActiveConnection>,
    pub app_stats: Vec<AppTrafficStat>,
    pub domain_stats: Vec<DomainTrafficStat>,
    pub logs: VecDeque<String>,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        let mut history = VecDeque::with_capacity(60);
        for _ in 0..60 {
            history.push_back((0, 0));
        }
        Self {
            state: ConnectionState::Disconnected,
            connected_since: None,
            active_server_name: String::new(),
            active_mode: VpnMode::Tun,
            down_bps: 0,
            up_bps: 0,
            session_down: 0,
            session_up: 0,
            proxy_bytes_total: 0,
            direct_bytes_total: 0,
            speed_history: history,
            proxy_delay_ms: None,
            proxy_delay_error: None,
            proxy_delay_detail: None,
            proxy_delay_testing: false,
            active_connections: Vec::new(),
            app_stats: Vec::new(),
            domain_stats: Vec::new(),
            logs: VecDeque::with_capacity(300),
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} ГБ", b / GB)
    } else if b >= MB {
        format!("{:.1} МБ", b / MB)
    } else if b >= KB {
        format!("{:.0} КБ", b / KB)
    } else {
        format!("{} Б", bytes)
    }
}

pub fn format_speed(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let b = bps as f64;
    if b >= MB {
        format!("{:.1} МБ/с", b / MB)
    } else if b >= KB {
        format!("{:.0} КБ/с", b / KB)
    } else {
        format!("{} Б/с", bps)
    }
}

pub fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{:02}:{:02}:{:02}", h, m, s)
    } else {
        format!("{:02}:{:02}", m, s)
    }
}

pub fn format_timestamp_date(ts: i64) -> String {
    if ts <= 0 {
        return "—".to_string();
    }
    // Some subscription panels return Unix timestamps in milliseconds
    let secs = if ts > 100_000_000_000 { ts / 1000 } else { ts };
    match Local.timestamp_opt(secs, 0).single() {
        Some(dt) => dt.format("%d.%m.%Y").to_string(),
        None => "—".to_string(),
    }
}

pub fn normalize_and_validate_rule(target: RuleTarget, input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Введите значение правила".to_string());
    }
    match target {
        RuleTarget::DomainSuffix => {
            let mut s = trimmed.to_lowercase();
            if let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
                s = rest.to_string();
            }
            if let Some((host_part, _)) = s.split_once('/') {
                s = host_part.to_string();
            }
            if let Some((host_part, _)) = s.split_once('?') {
                s = host_part.to_string();
            }
            if let Some((host_part, _)) = s.split_once(':') {
                s = host_part.to_string();
            }
            let mut s = s.trim_end_matches('.').trim().to_string();
            // Strip leading dot for multi-label domains (e.g. ".youtube.com" -> "youtube.com")
            // so sing-box domain_suffix matches both apex and subdomains; keep TLD suffixes like ".ru".
            if let Some(without_dot) = s.strip_prefix('.') {
                if without_dot.contains('.') {
                    s = without_dot.to_string();
                }
            }
            if s.is_empty() || s == "." || s.chars().any(char::is_whitespace) {
                return Err("Некорректный домен (пример: youtube.com или .ru)".to_string());
            }
            Ok(s)
        }
        RuleTarget::DomainKeyword => {
            let s = trimmed.to_lowercase();
            if s.chars().any(char::is_whitespace) {
                return Err("Ключевое слово не должно содержать пробелы".to_string());
            }
            Ok(s)
        }
        RuleTarget::ProcessName => {
            let unquoted = trimmed.trim_matches('"').trim();
            let base = unquoted
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(unquoted)
                .trim();
            if base.is_empty() {
                return Err("Укажите имя процесса (пример: cs2.exe)".to_string());
            }
            Ok(base.to_string())
        }
        RuleTarget::IpCidr => {
            use std::net::IpAddr;
            if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
                let clean_ip = ip_part.trim().trim_matches(['[', ']']);
                let ip = clean_ip.parse::<IpAddr>().map_err(|_| {
                    "Некорректный IP / CIDR (пример: 192.168.1.0/24 или 2001:db8::/32)".to_string()
                })?;
                let prefix = prefix_part.trim().parse::<u8>().map_err(|_| {
                    "Некорректная маска CIDR (0–32 для IPv4, 0–128 для IPv6)".to_string()
                })?;
                let max_prefix = match ip {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                if prefix > max_prefix {
                    return Err(format!("Маска CIDR должна быть 0–{}", max_prefix));
                }
                Ok(format!("{}/{}", ip, prefix))
            } else {
                let clean_ip = trimmed.trim_matches(['[', ']']);
                match clean_ip.parse::<IpAddr>() {
                    Ok(IpAddr::V4(ip)) => Ok(format!("{}/32", ip)),
                    Ok(IpAddr::V6(ip)) => Ok(format!("{}/128", ip)),
                    Err(_) => Err(
                        "Некорректный IP / CIDR (пример: 192.168.1.0/24 или 1.1.1.1/32)"
                            .to_string(),
                    ),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_and_validate_rule() {
        assert_eq!(
            normalize_and_validate_rule(RuleTarget::DomainSuffix, "https://YouTube.com/watch?v=1")
                .unwrap(),
            "youtube.com"
        );
        assert_eq!(
            normalize_and_validate_rule(RuleTarget::DomainSuffix, " .RU ").unwrap(),
            ".ru"
        );
        assert_eq!(
            normalize_and_validate_rule(RuleTarget::DomainSuffix, ".youtube.com").unwrap(),
            "youtube.com"
        );
        assert!(normalize_and_validate_rule(RuleTarget::DomainSuffix, "bad domain.com").is_err());
        assert!(normalize_and_validate_rule(RuleTarget::DomainSuffix, ".").is_err());

        assert_eq!(
            normalize_and_validate_rule(RuleTarget::DomainKeyword, " Google ").unwrap(),
            "google"
        );
        assert!(normalize_and_validate_rule(RuleTarget::DomainKeyword, "foo bar").is_err());

        assert_eq!(
            normalize_and_validate_rule(
                RuleTarget::ProcessName,
                r#""C:\Program Files\Discord\Discord.exe""#
            )
            .unwrap(),
            "Discord.exe"
        );

        assert_eq!(
            normalize_and_validate_rule(RuleTarget::IpCidr, "1.1.1.1").unwrap(),
            "1.1.1.1/32"
        );
        assert_eq!(
            normalize_and_validate_rule(RuleTarget::IpCidr, "[2001:db8::1]").unwrap(),
            "2001:db8::1/128"
        );
        assert_eq!(
            normalize_and_validate_rule(RuleTarget::IpCidr, "192.168.1.0/24").unwrap(),
            "192.168.1.0/24"
        );
        assert!(normalize_and_validate_rule(RuleTarget::IpCidr, "192.168.1.0/33").is_err());
        assert!(normalize_and_validate_rule(RuleTarget::IpCidr, "not-an-ip").is_err());
    }

    #[test]
    fn test_format_helpers_edge_cases() {
        assert_eq!(format_bytes(0), "0 Б");
        assert_eq!(format_bytes(u64::MAX), "17179869184.00 ГБ");
        assert_eq!(format_speed(0), "0 Б/с");
        assert_eq!(format_uptime(0), "00:00");
        assert_eq!(format_uptime(3661), "01:01:01");
        assert_eq!(format_timestamp_date(0), "—");
        assert_eq!(format_timestamp_date(-100), "—");
        // Milliseconds vs seconds produce the same formatted date
        assert_eq!(
            format_timestamp_date(1_801_577_169),
            format_timestamp_date(1_801_577_169_000)
        );
    }
}

pub fn new_uid(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let seq = UID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.update(seq.to_le_bytes());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.update(now.to_le_bytes());
    let d = h.finalize();
    d[..8].iter().map(|b| format!("{:02x}", b)).collect()
}
