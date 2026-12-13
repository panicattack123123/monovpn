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
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mode: VpnMode::Tun,
            auto_connect: true,
            mixed_port: 2080,
            clash_api_port: 19090,
            remote_dns: "1.1.1.1".to_string(),
            direct_dns: "77.88.8.8".to_string(),
            routing_preset: RoutingPreset::BypassRuAndLan,
            custom_rules: Vec::new(),
            hotkey_enabled: true,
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
                            "Failed to parse config.json (backing up to config.json.bak): {}",
                            e
                        ));
                        let bak = Self::data_dir().join("config.json.bak");
                        let _ = std::fs::copy(&path, &bak);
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
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let target = Self::config_file();
        let seq = UID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("config.{}.{}.tmp", std::process::id(), seq));
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let written = (|| -> std::io::Result<()> {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(json.as_bytes())?;
                f.sync_all()?;
                Ok(())
            })();
            if written.is_ok() {
                let mut renamed = false;
                for _ in 0..3 {
                    if std::fs::rename(&tmp, &target).is_ok() {
                        renamed = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if !renamed {
                    let _ = std::fs::remove_file(&tmp);
                }
            } else {
                let _ = std::fs::remove_file(&tmp);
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
    match Local.timestamp_opt(ts, 0).single() {
        Some(dt) => dt.format("%d.%m.%Y").to_string(),
        None => "—".to_string(),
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
