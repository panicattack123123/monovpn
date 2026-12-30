use eframe::egui::{
    self, Align, Color32, CursorIcon, FontFamily, FontId, Frame, Key, Layout, Margin, Rect,
    RichText, Rounding, Sense, Stroke, Vec2, ViewportCommand,
};
use mono_core::theme::{active_tokens, font_mono_medium, handle_frameless_resize, ThemeSync};
use mono_core::updater::UpdaterHandle;
use mono_core::widgets::{
    toast_overlay, update_badge_interactive, update_modal_overlay, update_settings_row,
};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::model::{
    format_bytes, format_speed, format_timestamp_date, format_uptime, new_uid,
    normalize_and_validate_rule, AppConfig, ConnectionState, Language, RoutingPreset, RoutingRule,
    RuleAction, RuleTarget, SubscriptionInfo, TelemetrySnapshot, VpnMode,
};
use crate::parser::{parse_subscription_body, parse_uri};
use crate::singbox::{
    find_singbox_exe, get_singbox_version, is_valid_dns_spec, ControllerCmd, VpnController,
};
use crate::tray::{AppTray, TrayAction};
use crate::win_api::{
    apply_dwm_style_for_theme, emergency_reset_system_proxy, get_autostart_state,
    get_clipboard_text, get_device_hwid, hide_hwnd, hide_window_and_restore_focus, is_elevated,
    is_window_visible, new_hidden_command, notify_hotkey_listener, park_hwnd_offscreen,
    position_hwnd_on_cursor_monitor, relaunch_as_admin, set_autostart, set_system_proxy,
    show_window_fullscreen_aware, spawn_hotkey_listener, wake_hidden_hwnd, AutostartState,
    DeviceIdentity, MonitorTarget, RevealOptions, SingleInstanceGuard, WindowAnchor,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Servers,
    Traffic,
    Routing,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerSort {
    Order,
    Ping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficSubTab {
    Apps,
    Domains,
    Connections,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteFilter {
    All,
    Proxy,
    Direct,
}

pub struct MonovpnApp {
    ctrl: Arc<VpnController>,
    instance_guard: Option<Arc<SingleInstanceGuard>>,
    _shutdown_listener: Option<mono_core::win::GracefulShutdownListener>,
    _tray_sync_watcher: Option<mono_core::win::ChildTraySyncWatcher>,
    tray_sync_dirty: Arc<AtomicBool>,
    shutdown_requested: Arc<AtomicBool>,
    watcher_stop: Arc<AtomicBool>,
    watcher_thread: Option<std::thread::JoinHandle<()>>,
    show_requested: Arc<AtomicBool>,
    tray: Option<AppTray>,
    hwnd: isize,
    tab: Tab,
    visible: Arc<AtomicBool>,
    dwm_applied: bool,
    startup_stage: u8,
    hide_after_first_frame: bool,
    was_visible: bool,
    pending_reveal: bool,
    repaint_burst: u8,
    prev_fg_hwnd: isize,
    temp_topmost: bool,
    force_quit: bool,

    // Cached system state
    elevated: bool,
    autostart: AutostartState,
    device: DeviceIdentity,
    singbox_version: Option<String>,
    singbox_path: Option<PathBuf>,
    core_probe_rx: Option<Receiver<(Option<String>, Option<PathBuf>)>>,
    last_core_check: Instant,
    last_tray_update: Instant,
    last_tray_retry: Instant,
    last_hide_tray_check: Instant,
    hide_tray_cached: bool,
    last_tray_state_tag: u8,
    hotkey_rx: Receiver<()>,
    hotkey_enabled_flag: Arc<AtomicBool>,

    // UI inputs
    import_input: String,
    server_search: String,
    server_sort: ServerSort,
    traffic_tab: TrafficSubTab,
    traffic_search: String,
    route_filter: RouteFilter,
    new_rule_target: RuleTarget,
    new_rule_value: String,
    new_rule_action: RuleAction,

    // Settings string buffers
    mixed_port_buf: String,
    clash_port_buf: String,
    remote_dns_buf: String,
    direct_dns_buf: String,

    status_toast: Option<(String, Instant)>,
    updater: UpdaterHandle,
    theme: ThemeSync,
}

impl MonovpnApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        ctrl: Arc<VpnController>,
        instance_guard: SingleInstanceGuard,
        start_minimized: bool,
        auto_connect: bool,
    ) -> Self {
        let theme = ThemeSync::load_and_apply(&cc.egui_ctx);

        let hwnd = cc
            .window_handle()
            .ok()
            .and_then(|h| match h.as_raw() {
                RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
                _ => None,
            })
            .unwrap_or(0);

        if start_minimized {
            park_hwnd_offscreen(hwnd);
        } else {
            position_hwnd_on_cursor_monitor(hwnd);
            apply_dwm_style_for_theme(hwnd, theme.tokens.is_dark, theme.tokens.border_colorref());
        }

        let visible = Arc::new(AtomicBool::new(!start_minimized));
        let show_requested = Arc::new(AtomicBool::new(false));
        let ctx_clone = cc.egui_ctx.clone();
        let vis_cb = visible.clone();
        ctrl.set_repaint_callback(Box::new(move |wake_if_hidden| {
            if vis_cb.load(Ordering::Relaxed) {
                ctx_clone.request_repaint();
            } else if wake_if_hidden {
                wake_hidden_hwnd(hwnd);
            }
        }));
        let (init_mode, init_routing, mixed_p, clash_p, rem_dns, dir_dns, hk_enabled) = ctrl
            .config
            .lock()
            .map(|c| {
                (
                    c.settings.mode,
                    c.settings.routing_preset,
                    c.settings.mixed_port.to_string(),
                    c.settings.clash_api_port.to_string(),
                    c.settings.remote_dns.clone(),
                    c.settings.direct_dns.clone(),
                    c.settings.hotkey_enabled,
                )
            })
            .unwrap_or((
                VpnMode::Tun,
                RoutingPreset::BypassRuAndLan,
                "2080".into(),
                "19090".into(),
                "tls://1.1.1.1".into(),
                "77.88.8.8".into(),
                true,
            ));

        let initial_hide_tray = crate::win_api::should_hide_tray();
        let tray = if initial_hide_tray {
            None
        } else {
            AppTray::new(
                cc.egui_ctx.clone(),
                visible.clone(),
                hwnd,
                init_mode,
                init_routing,
            )
            .ok()
        };
        let tray_sync_dirty = Arc::new(AtomicBool::new(false));
        let _tray_sync_watcher = mono_core::win::ChildTraySyncWatcher::spawn(initial_hide_tray, {
            let dirty = tray_sync_dirty.clone();
            let ctx_t = cc.egui_ctx.clone();
            move |_hide| {
                dirty.store(true, Ordering::SeqCst);
                wake_hidden_hwnd(hwnd);
                ctx_t.request_repaint();
            }
        });
        let guard = Arc::new(instance_guard);
        let watcher_stop = Arc::new(AtomicBool::new(false));
        let watcher_thread = Some(spawn_instance_watcher(
            guard.clone(),
            cc.egui_ctx.clone(),
            ctrl.stop.clone(),
            watcher_stop.clone(),
            visible.clone(),
            show_requested.clone(),
            hwnd,
        ));

        let (hk_tx, hotkey_rx) = mpsc::channel();
        let hotkey_enabled_flag = Arc::new(AtomicBool::new(hk_enabled));
        spawn_hotkey_listener(hk_tx, ctrl.stop.clone(), hotkey_enabled_flag.clone(), hwnd);

        let updater = UpdaterHandle::spawn(
            "panicattack123123/monovpn",
            env!("CARGO_PKG_VERSION"),
            {
                let cfg = ctrl.config.clone();
                move || cfg.lock().map(|c| c.check_updates).unwrap_or(true)
            },
            {
                let stop = ctrl.stop.clone();
                move || stop.load(Ordering::Relaxed)
            },
            {
                let ctx = cc.egui_ctx.clone();
                let vis = visible.clone();
                move || {
                    if vis.load(Ordering::Relaxed) {
                        ctx.request_repaint();
                    }
                }
            },
        );

        if auto_connect {
            ctrl.send(ControllerCmd::Connect);
        }

        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let _shutdown_listener = mono_core::win::GracefulShutdownListener::spawn({
            let flag = shutdown_requested.clone();
            let ctx_s = cc.egui_ctx.clone();
            move || {
                flag.store(true, Ordering::SeqCst);
                wake_hidden_hwnd(hwnd);
                ctx_s.request_repaint();
            }
        });

        Self {
            ctrl,
            instance_guard: Some(guard),
            _shutdown_listener,
            _tray_sync_watcher,
            tray_sync_dirty,
            shutdown_requested,
            watcher_stop,
            watcher_thread,
            show_requested,
            tray,
            hwnd,
            tab: Tab::Overview,
            visible,
            dwm_applied: !start_minimized,
            startup_stage: 0,
            hide_after_first_frame: start_minimized,
            was_visible: !start_minimized,
            pending_reveal: false,
            repaint_burst: 2,
            prev_fg_hwnd: 0,
            temp_topmost: false,
            force_quit: false,
            elevated: is_elevated(),
            autostart: get_autostart_state(),
            device: get_device_hwid(),
            singbox_version: get_singbox_version(),
            singbox_path: find_singbox_exe(),
            core_probe_rx: None,
            last_core_check: Instant::now(),
            last_tray_update: Instant::now() - Duration::from_secs(5),
            last_tray_retry: Instant::now(),
            last_hide_tray_check: Instant::now(),
            hide_tray_cached: initial_hide_tray,
            last_tray_state_tag: 255,
            hotkey_rx,
            hotkey_enabled_flag,
            import_input: String::new(),
            server_search: String::new(),
            server_sort: ServerSort::Order,
            traffic_tab: TrafficSubTab::Apps,
            traffic_search: String::new(),
            route_filter: RouteFilter::All,
            new_rule_target: RuleTarget::DomainSuffix,
            new_rule_value: String::new(),
            new_rule_action: RuleAction::Direct,
            mixed_port_buf: mixed_p,
            clash_port_buf: clash_p,
            remote_dns_buf: rem_dns,
            direct_dns_buf: dir_dns,
            status_toast: None,
            updater,
            theme,
        }
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), Instant::now()));
    }

    fn release_instance_guard(&mut self) {
        self.watcher_stop.store(true, Ordering::SeqCst);
        if let Some(ref g) = self.instance_guard {
            g.signal_waiter();
        }
        if let Some(handle) = self.watcher_thread.take() {
            let _ = handle.join();
        }
        // Watcher thread has joined, so this drops the sole remaining Arc and closes the Windows mutex.
        let _ = self.instance_guard.take();
    }

    fn reacquire_instance_guard(&mut self, ctx: &egui::Context) {
        if self.instance_guard.is_some() {
            return;
        }
        if let Some(g) = SingleInstanceGuard::acquire() {
            let guard = Arc::new(g);
            let watcher_stop = Arc::new(AtomicBool::new(false));
            let handle = spawn_instance_watcher(
                guard.clone(),
                ctx.clone(),
                self.ctrl.stop.clone(),
                watcher_stop.clone(),
                self.visible.clone(),
                self.show_requested.clone(),
                self.hwnd,
            );
            self.watcher_stop = watcher_stop;
            self.watcher_thread = Some(handle);
            self.instance_guard = Some(guard);
        }
    }

    fn relaunch_elevated(&mut self, ctx: &egui::Context) {
        self.release_instance_guard();
        if relaunch_as_admin().is_ok() {
            self.force_quit = true;
            self.ctrl.shutdown();
            ctx.send_viewport_cmd(ViewportCommand::Close);
        } else {
            self.reacquire_instance_guard(ctx);
            self.show_toast("Не удалось запросить права админа");
        }
    }

    fn reveal_now(&mut self, ctx: &egui::Context) {
        self.theme.sync_now(ctx, self.hwnd);
        let out = show_window_fullscreen_aware(
            self.hwnd,
            RevealOptions {
                width_logical: 920.0,
                height_logical: 660.0,
                anchor: WindowAnchor::Center,
                monitor: MonitorTarget::Cursor,
                always_topmost: false,
                toolwindow: false,
            },
        );
        if out.prev_fg_hwnd != 0 {
            self.prev_fg_hwnd = out.prev_fg_hwnd;
        }
        self.temp_topmost = out.topmost_applied;
        apply_dwm_style_for_theme(
            self.hwnd,
            self.theme.tokens.is_dark,
            self.theme.tokens.border_colorref(),
        );
        self.dwm_applied = true;
    }

    fn set_visible(&mut self, ctx: &egui::Context, show: bool) {
        self.visible.store(show, Ordering::Relaxed);
        if show {
            self.theme.sync_now(ctx, self.hwnd);
            if !self.was_visible || !is_window_visible(self.hwnd) {
                self.was_visible = true;
                self.pending_reveal = true;
                self.dwm_applied = false;
                wake_hidden_hwnd(self.hwnd);
                ctx.request_repaint();
            } else {
                self.reveal_now(ctx);
                self.repaint_burst = 2;
                ctx.request_repaint();
            }
        } else {
            self.was_visible = false;
            self.pending_reveal = false;
            self.repaint_burst = 0;
            let prev = std::mem::take(&mut self.prev_fg_hwnd);
            let drop_tm = std::mem::take(&mut self.temp_topmost);
            hide_window_and_restore_focus(self.hwnd, prev, drop_tm);
        }
    }

    fn toggle_connect(&mut self) {
        let is_active = self
            .ctrl
            .telemetry
            .lock()
            .map(|t| {
                matches!(
                    t.state,
                    ConnectionState::Connected | ConnectionState::Connecting
                )
            })
            .unwrap_or(false);
        if is_active {
            self.ctrl.send(ControllerCmd::Disconnect);
        } else {
            self.ctrl.send(ControllerCmd::Connect);
        }
    }

    fn spawn_core_probe(&mut self) {
        if self.core_probe_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.core_probe_rx = Some(rx);
        std::thread::spawn(move || {
            let ver = get_singbox_version();
            let path = find_singbox_exe();
            let _ = tx.send((ver, path));
        });
    }

    fn switch_mode(&mut self, new_mode: VpnMode) {
        let changed = if let Ok(mut cfg) = self.ctrl.config.lock() {
            if cfg.settings.mode != new_mode {
                cfg.settings.mode = new_mode;
                cfg.save();
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed {
            let is_active = self
                .ctrl
                .telemetry
                .lock()
                .map(|t| {
                    matches!(
                        t.state,
                        ConnectionState::Connected | ConnectionState::Connecting
                    )
                })
                .unwrap_or(false);
            if is_active {
                self.ctrl.send(ControllerCmd::Reconnect);
            }
        }
    }

    fn handle_background_events(&mut self, ctx: &egui::Context) -> bool {
        let mut show_signal = self.show_requested.swap(false, Ordering::SeqCst);

        while self.hotkey_rx.try_recv().is_ok() {
            self.toggle_connect();
        }

        let actions = if let Some(ref tray) = self.tray {
            tray.poll_actions()
        } else {
            Vec::new()
        };

        for action in actions {
            match action {
                TrayAction::ToggleWindow => {
                    let currently_open = self.was_visible && is_window_visible(self.hwnd);
                    if currently_open {
                        self.set_visible(ctx, false);
                    } else {
                        show_signal = true;
                        self.visible.store(true, Ordering::Relaxed);
                    }
                }
                TrayAction::ShowWindow => {
                    show_signal = true;
                    self.visible.store(true, Ordering::Relaxed);
                }
                TrayAction::ToggleConnect => self.toggle_connect(),
                TrayAction::Reconnect => {
                    let is_active = self
                        .ctrl
                        .telemetry
                        .lock()
                        .map(|t| {
                            matches!(
                                t.state,
                                ConnectionState::Connected | ConnectionState::Connecting
                            )
                        })
                        .unwrap_or(false);
                    if is_active {
                        self.ctrl.send(ControllerCmd::Reconnect);
                    } else {
                        self.ctrl.send(ControllerCmd::Connect);
                    }
                }
                TrayAction::ToggleMode => {
                    let cur = self
                        .ctrl
                        .config
                        .lock()
                        .map(|c| c.settings.mode)
                        .unwrap_or(VpnMode::Tun);
                    let next = match cur {
                        VpnMode::Tun => VpnMode::SystemProxy,
                        VpnMode::SystemProxy => VpnMode::Tun,
                    };
                    self.switch_mode(next);
                }
                TrayAction::CycleRouting => {
                    let changed = if let Ok(mut cfg) = self.ctrl.config.lock() {
                        let has_custom = cfg.settings.custom_rules.iter().any(|r| r.enabled);
                        let next = match cfg.settings.routing_preset {
                            RoutingPreset::BypassRuAndLan => RoutingPreset::Global,
                            RoutingPreset::Global => {
                                if has_custom {
                                    RoutingPreset::CustomOnly
                                } else {
                                    RoutingPreset::BypassRuAndLan
                                }
                            }
                            RoutingPreset::CustomOnly => RoutingPreset::BypassRuAndLan,
                        };
                        cfg.settings.routing_preset = next;
                        cfg.save();
                        true
                    } else {
                        false
                    };
                    if changed {
                        let is_active = self
                            .ctrl
                            .telemetry
                            .lock()
                            .map(|t| {
                                matches!(
                                    t.state,
                                    ConnectionState::Connected | ConnectionState::Connecting
                                )
                            })
                            .unwrap_or(false);
                        if is_active {
                            self.ctrl.send(ControllerCmd::Reconnect);
                        }
                    }
                }
                TrayAction::OpenDataFolder => {
                    let dir = AppConfig::data_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    if let Err(e) = new_hidden_command("explorer").arg(dir).spawn() {
                        crate::win_api::append_app_log(&format!(
                            "Failed to open data folder via explorer: {}",
                            e
                        ));
                    }
                }
                TrayAction::Quit => {
                    self.force_quit = true;
                    self.release_instance_guard();
                    self.ctrl.shutdown();
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }

        if let Some(msg) = self.ctrl.take_toast() {
            self.show_toast(msg);
        }

        if let Some(ref rx) = self.core_probe_rx {
            if let Ok((ver, path)) = rx.try_recv() {
                self.singbox_version = ver;
                self.singbox_path = path;
                self.core_probe_rx = None;
            }
        }

        let tray_dirty = self.tray_sync_dirty.swap(false, Ordering::AcqRel);
        if tray_dirty || self.last_hide_tray_check.elapsed() >= Duration::from_secs(1) {
            self.last_hide_tray_check = Instant::now();
            self.hide_tray_cached = crate::win_api::should_hide_tray();
        }

        if self.hide_tray_cached {
            if self.tray.is_some() {
                self.tray = None;
            }
        } else if self.tray.is_none()
            && (tray_dirty || self.last_tray_retry.elapsed() >= Duration::from_secs(2))
        {
            self.last_tray_retry = Instant::now();
            let (mode, routing) = self
                .ctrl
                .config
                .lock()
                .map(|c| (c.settings.mode, c.settings.routing_preset))
                .unwrap_or((VpnMode::Tun, RoutingPreset::BypassRuAndLan));
            if let Ok(t) = AppTray::new(
                ctx.clone(),
                self.visible.clone(),
                self.hwnd,
                mode,
                routing,
            ) {
                self.tray = Some(t);
            }
        }

        if self.ctrl.core_version_dirty.swap(false, Ordering::SeqCst) {
            self.spawn_core_probe();
            self.show_toast("Ядро sing-box обновлено");
        } else if self.last_core_check.elapsed() >= Duration::from_secs(4) {
            self.last_core_check = Instant::now();
            if !self.ctrl.busy_core_download.load(Ordering::Relaxed)
                && self.singbox_version.is_none()
            {
                self.spawn_core_probe();
            }
        }

        let cur_state_tag = self
            .ctrl
            .telemetry
            .lock()
            .map(|tel| match tel.state {
                ConnectionState::Disconnected => 0,
                ConnectionState::Connecting => 1,
                ConnectionState::Connected => 2,
                ConnectionState::Error(_) => 3,
            })
            .unwrap_or(0);

        if cur_state_tag != self.last_tray_state_tag
            || self.last_tray_update.elapsed() >= Duration::from_secs(1)
        {
            self.last_tray_state_tag = cur_state_tag;
            self.last_tray_update = Instant::now();
            let (cfg_mode, routing) = self
                .ctrl
                .config
                .lock()
                .map(|c| (c.settings.mode, c.settings.routing_preset))
                .unwrap_or((VpnMode::Tun, RoutingPreset::BypassRuAndLan));
            if let Ok(tel) = self.ctrl.telemetry.lock() {
                let connected = matches!(tel.state, ConnectionState::Connected);
                let active = matches!(
                    tel.state,
                    ConnectionState::Connected | ConnectionState::Connecting
                );
                let display_mode = match tel.state {
                    ConnectionState::Connected | ConnectionState::Connecting => tel.active_mode,
                    _ => cfg_mode,
                };
                let tip = match &tel.state {
                    ConnectionState::Connected => format!(
                        "mono.vpn · {} ({}) · ↓ {} ↑ {}",
                        tel.active_server_name,
                        display_mode.short_label(),
                        format_speed(tel.down_bps),
                        format_speed(tel.up_bps)
                    ),
                    ConnectionState::Connecting => {
                        format!("mono.vpn · Подключение ({})...", display_mode.short_label())
                    }
                    ConnectionState::Error(_) => "mono.vpn · Ошибка подключения".to_string(),
                    ConnectionState::Disconnected => {
                        format!("mono.vpn · Отключено ({})", display_mode.short_label())
                    }
                };
                if let Some(ref mut tray) = self.tray {
                    tray.update_status(connected, active, display_mode, routing, &tip);
                }
            }
        }

        show_signal
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) -> bool {
        if ctx.wants_keyboard_input() {
            return false;
        }
        let (esc, next_tab) = ctx.input(|i| {
            if !i.modifiers.is_none() {
                return (false, None);
            }
            let esc = i.key_pressed(Key::Escape);
            let tab = if i.key_pressed(Key::Num1) {
                Some(Tab::Overview)
            } else if i.key_pressed(Key::Num2) {
                Some(Tab::Servers)
            } else if i.key_pressed(Key::Num3) {
                Some(Tab::Traffic)
            } else if i.key_pressed(Key::Num4) {
                Some(Tab::Routing)
            } else if i.key_pressed(Key::Num5) {
                Some(Tab::Settings)
            } else {
                None
            };
            (esc, tab)
        });
        if esc {
            if !self.updater.snapshot().modal_open {
                self.set_visible(ctx, false);
                return true;
            }
            return false;
        }
        if let Some(t) = next_tab {
            self.tab = t;
        }
        false
    }

    fn import_text(&mut self, raw_input: &str) {
        let trimmed = raw_input.trim_start_matches('\u{FEFF}').trim();
        if trimmed.is_empty() {
            self.show_toast("Вставьте ссылку подписки или ключ");
            return;
        }

        let mut added_subs = 0usize;
        let mut duplicate_subs = 0usize;
        let mut added_nodes = 0usize;
        let mut first_sub_id: Option<String> = None;

        for line in trimmed.lines() {
            let l = line.trim_start_matches('\u{FEFF}').trim();
            if l.is_empty() {
                continue;
            }
            let lower = l.to_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                let already = self
                    .ctrl
                    .config
                    .lock()
                    .map(|c| c.subscriptions.iter().any(|s| s.url == l))
                    .unwrap_or(false);
                if already {
                    duplicate_subs += 1;
                    continue;
                }
                let sub_id = new_uid(l);
                let host_name = url::Url::parse(l)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| "Подписка".to_string());
                if let Ok(mut cfg) = self.ctrl.config.lock() {
                    cfg.subscriptions.push(SubscriptionInfo {
                        id: sub_id.clone(),
                        name: host_name,
                        url: l.to_string(),
                        send_hwid: true,
                        last_updated: None,
                        update_interval_hours: 1,
                        upload_bytes: None,
                        download_bytes: None,
                        total_bytes: None,
                        expire_timestamp: None,
                        last_error: None,
                        hwid_warning: None,
                    });
                    cfg.save();
                }
                first_sub_id = Some(sub_id);
                added_subs += 1;
            } else if let Ok(node) = parse_uri(l, None) {
                if let Ok(mut cfg) = self.ctrl.config.lock() {
                    let nid = node.id.clone();
                    cfg.servers.push(node);
                    if cfg.selected_server_id.is_none() {
                        cfg.selected_server_id = Some(nid);
                    }
                    cfg.save();
                }
                added_nodes += 1;
            }
        }

        if let Some(sub_id) = first_sub_id {
            if added_subs == 1 {
                self.ctrl.send(ControllerCmd::RefreshSubscription(sub_id));
            } else {
                self.ctrl.send(ControllerCmd::RefreshAllSubscriptions);
            }
        }

        if added_subs > 0 {
            self.import_input.clear();
            self.show_toast("Подписка добавлена, загружаем серверы...");
        } else if added_nodes > 0 {
            self.import_input.clear();
            self.show_toast(format!("Добавлено серверов: {}", added_nodes));
        } else if duplicate_subs > 0 {
            self.show_toast("Эта подписка уже добавлена");
        } else {
            // Fallback: Base64 subscription blob or raw sing-box JSON config
            let (fallback_nodes, warning) = parse_subscription_body(trimmed, None);
            if !fallback_nodes.is_empty() {
                let count = fallback_nodes.len();
                if let Ok(mut cfg) = self.ctrl.config.lock() {
                    for node in fallback_nodes {
                        let nid = node.id.clone();
                        cfg.servers.push(node);
                        if cfg.selected_server_id.is_none() {
                            cfg.selected_server_id = Some(nid);
                        }
                    }
                    cfg.save();
                }
                self.import_input.clear();
                self.show_toast(format!("Добавлено серверов: {}", count));
            } else if let Some(warn) = warning {
                self.show_toast(format!("Ответ провайдера: {}", warn));
            } else {
                self.show_toast("Не удалось распознать ссылку");
            }
        }
    }

    fn add_quick_rule(&mut self, target: RuleTarget, value: String, action: RuleAction) -> bool {
        let val = match normalize_and_validate_rule(target, &value) {
            Ok(norm) => norm,
            Err(msg) => {
                if !value.trim().is_empty() {
                    self.show_toast(msg);
                }
                return false;
            }
        };
        let mut added = false;
        if let Ok(mut cfg) = self.ctrl.config.lock() {
            if let Some(existing) = cfg
                .settings
                .custom_rules
                .iter_mut()
                .find(|r| r.target == target && r.value.eq_ignore_ascii_case(&val))
            {
                existing.action = action;
                existing.enabled = true;
            } else {
                cfg.settings.custom_rules.push(RoutingRule {
                    id: new_uid(&val),
                    enabled: true,
                    target,
                    value: val.clone(),
                    action,
                });
            }
            cfg.save();
            added = true;
        }
        if added {
            self.show_toast(format!("Правило: {} → {}", val, action.label()));
            let is_active = self
                .ctrl
                .telemetry
                .lock()
                .map(|t| {
                    matches!(
                        t.state,
                        ConnectionState::Connected | ConnectionState::Connecting
                    )
                })
                .unwrap_or(false);
            if is_active {
                self.ctrl.send(ControllerCmd::Reconnect);
            }
        }
        added
    }
}

fn spawn_instance_watcher(
    guard: Arc<SingleInstanceGuard>,
    ctx: egui::Context,
    app_stop: Arc<AtomicBool>,
    watcher_stop: Arc<AtomicBool>,
    visible: Arc<AtomicBool>,
    show_requested: Arc<AtomicBool>,
    hwnd: isize,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !app_stop.load(Ordering::Relaxed) && !watcher_stop.load(Ordering::SeqCst) {
            if guard.wait_show_until_signaled() {
                if app_stop.load(Ordering::Relaxed) || watcher_stop.load(Ordering::SeqCst) {
                    break;
                }
                visible.store(true, Ordering::Relaxed);
                show_requested.store(true, Ordering::SeqCst);
                wake_hidden_hwnd(hwnd);
                ctx.request_repaint();
            } else {
                break;
            }
        }
    })
}

impl eframe::App for MonovpnApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.release_instance_guard();
        notify_hotkey_listener(true);
        self.ctrl.shutdown();
        emergency_reset_system_proxy();
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        self.theme.tokens.clear_color()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let show_signal = self.handle_background_events(ctx);

        if self.shutdown_requested.swap(false, Ordering::SeqCst) {
            self.force_quit = true;
            self.tray = None;
            self.release_instance_guard();
            self.ctrl.shutdown();
            emergency_reset_system_proxy();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        if self.force_quit {
            return;
        }

        if ctx.input(|i| i.viewport().close_requested()) && !self.force_quit {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.set_visible(ctx, false);
        }

        if show_signal && self.startup_stage < 2 {
            self.hide_after_first_frame = false;
        }

        let mut is_vis = self.visible.load(Ordering::Relaxed);

        // Detect visibility transition triggered from tray/single-instance thread:
        // render 1 fresh UI frame while still hidden, then reveal on the very next frame so
        // DWM never flashes a stale/black OpenGL back-buffer.
        if self.startup_stage >= 2 {
            if is_vis && (!self.was_visible || (show_signal && !is_window_visible(self.hwnd))) {
                self.theme.sync_now(ctx, self.hwnd);
                self.was_visible = true;
                self.pending_reveal = true;
                self.dwm_applied = false;
            } else if !is_vis && self.was_visible {
                self.set_visible(ctx, false);
            } else if self.pending_reveal && is_vis {
                self.pending_reveal = false;
                self.reveal_now(ctx);
                self.repaint_burst = 3;
            } else if show_signal && is_vis {
                self.reveal_now(ctx);
                self.repaint_burst = 2;
            }
        }

        // Frame 0 renders once offscreen (with active=false when --minimized); Frame 1 hides via hide_hwnd
        // so winit's internal VISIBLE flag stays synced (prevents taskbar-minimize vanish bug).
        let mut force_render_frame = false;
        if self.startup_stage == 0 {
            force_render_frame = true;
            self.startup_stage = 1;
            if self.hide_after_first_frame {
                self.was_visible = false;
                self.visible.store(false, Ordering::Relaxed);
                is_vis = false;
            }
            ctx.request_repaint();
        } else if self.startup_stage == 1 {
            self.startup_stage = 2;
            if self.hide_after_first_frame {
                self.hide_after_first_frame = false;
                self.was_visible = false;
                self.visible.store(false, Ordering::Relaxed);
                hide_hwnd(self.hwnd);
                return;
            }
            self.reveal_now(ctx);
            self.was_visible = true;
            self.repaint_burst = 2;
        }

        if is_vis && !self.pending_reveal && !self.dwm_applied {
            apply_dwm_style_for_theme(
                self.hwnd,
                self.theme.tokens.is_dark,
                self.theme.tokens.border_colorref(),
            );
            self.dwm_applied = true;
        }

        if is_vis && !self.pending_reveal {
            if self.handle_shortcuts(ctx) {
                is_vis = false;
            } else {
                handle_frameless_resize(ctx);
            }
        }

        if !is_vis && !force_render_frame {
            return;
        }

        if is_vis {
            self.theme.poll(ctx, self.hwnd);
        }
        let th = self.theme.tokens;

        if let Some((_, t)) = &self.status_toast {
            if t.elapsed() > Duration::from_secs(3) {
                self.status_toast = None;
            }
        }

        let tel: TelemetrySnapshot = self
            .ctrl
            .telemetry
            .lock()
            .map(|t| t.clone())
            .unwrap_or_default();

        let outer = Frame::none()
            .fill(th.bg)
            .stroke(Stroke::new(1.0_f32, th.border))
            .inner_margin(Margin::same(0.0));

        egui::CentralPanel::default().frame(outer).show(ctx, |ui| {
            self.render_header(ui, ctx, &tel);

            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(rect, 0.0, th.border);

            egui::ScrollArea::vertical()
                .auto_shrink([false; 2])
                .show(ui, |ui| {
                    Frame::none()
                        .inner_margin(Margin::symmetric(20.0, 16.0))
                        .show(ui, |ui| match self.tab {
                            Tab::Overview => self.render_overview_tab(ui, ctx, &tel),
                            Tab::Servers => self.render_servers_tab(ui, &tel),
                            Tab::Traffic => self.render_traffic_tab(ui, &tel),
                            Tab::Routing => self.render_routing_tab(ui, &tel),
                            Tab::Settings => self.render_settings_tab(ui, ctx),
                        });
                });

            if let Some((ref msg, _)) = self.status_toast {
                toast_overlay(ctx, "monovpn_toast", msg);
            }
        });

        let mut restart_for_update = false;
        update_modal_overlay(ctx, &self.updater, "mono.vpn", true, || {
            restart_for_update = true;
        });
        if restart_for_update {
            if let Ok(c) = self.ctrl.config.lock() {
                c.save();
            }
            self.ctrl.shutdown();
            self.force_quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        // Schedule next frame strictly without arming timers on hidden windows
        if self.pending_reveal {
            ctx.request_repaint();
            wake_hidden_hwnd(self.hwnd);
        } else if self.startup_stage < 2 {
            ctx.request_repaint();
        } else if self.repaint_burst > 0 {
            self.repaint_burst -= 1;
            ctx.request_repaint();
        } else if is_vis && self.visible.load(Ordering::Relaxed) && is_window_visible(self.hwnd) {
            let live = matches!(
                tel.state,
                ConnectionState::Connected | ConnectionState::Connecting
            ) || self.status_toast.is_some()
                || self.ctrl.busy_ping.load(Ordering::Relaxed)
                || self.ctrl.busy_sub_refresh.load(Ordering::Relaxed)
                || self.ctrl.busy_core_download.load(Ordering::Relaxed);
            ctx.request_repaint_after(Duration::from_millis(if live { 500 } else { 1500 }));
        }
    }
}

fn tr<'a>(lang: Language, ru: &'a str, en: &'a str) -> &'a str {
    match lang {
        Language::Ru => ru,
        Language::En => en,
    }
}

impl MonovpnApp {
    fn current_lang(&self) -> Language {
        self.ctrl
            .config
            .lock()
            .map(|c| c.settings.language)
            .unwrap_or(Language::Ru)
    }

    fn render_header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tel: &TelemetrySnapshot) {
        let th = self.theme.tokens;
        let lang = self.current_lang();
        let header_height = 48.0;
        let (header_rect, header_resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), header_height),
            Sense::click_and_drag(),
        );

        if header_resp.drag_started() {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }

        ui.painter().rect_filled(header_rect, 0.0, th.bg);

        let mut child_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(header_rect.shrink2(Vec2::new(18.0, 0.0)))
                .layout(Layout::left_to_right(Align::Center)),
        );

        child_ui.label(
            RichText::new("mono.vpn")
                .font(font_mono_medium(14.5))
                .color(th.text),
        );

        child_ui.add_space(10.0);

        let (cfg_mode, hotkey_on) = self
            .ctrl
            .config
            .lock()
            .map(|c| (c.settings.mode, c.settings.hotkey_enabled))
            .unwrap_or((VpnMode::Tun, true));
        let mode = match tel.state {
            ConnectionState::Connected | ConnectionState::Connecting => tel.active_mode,
            _ => cfg_mode,
        };

        let is_connected = matches!(tel.state, ConnectionState::Connected);
        let (dot_col, status_txt) = match &tel.state {
            ConnectionState::Connected => (th.ok, format!("{} · ON", mode.short_label())),
            ConnectionState::Connecting => (th.warn, format!("{} · ...", mode.short_label())),
            ConnectionState::Error(_) => (th.danger, "ERR".to_string()),
            ConnectionState::Disconnected => (th.muted, mode.short_label().to_string()),
        };

        let pill_fill = if is_connected {
            Color32::from_rgba_unmultiplied(th.ok.r(), th.ok.g(), th.ok.b(), 26)
        } else {
            th.elevated
        };
        let pill_stroke = if is_connected {
            Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(th.ok.r(), th.ok.g(), th.ok.b(), 90),
            )
        } else {
            Stroke::new(1.0_f32, th.border)
        };
        let pill_text_col = if is_connected { th.ok } else { th.muted };

        Frame::none()
            .fill(pill_fill)
            .stroke(pill_stroke)
            .rounding(Rounding::same(6.0))
            .inner_margin(Margin::symmetric(8.0, 3.0))
            .show(&mut child_ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.0, dot_col);
                    ui.label(
                        RichText::new(status_txt)
                            .font(FontId::new(11.0, FontFamily::Monospace))
                            .color(pill_text_col),
                    );
                });
            });

        child_ui.add_space(10.0);

        let tabs = [
            (Tab::Overview, tr(lang, "Обзор", "Overview")),
            (Tab::Servers, tr(lang, "Серверы", "Servers")),
            (Tab::Traffic, tr(lang, "Трафик", "Traffic")),
            (Tab::Routing, tr(lang, "Роутинг", "Routing")),
            (Tab::Settings, tr(lang, "Настройки", "Settings")),
        ];

        for (tab, label) in tabs {
            let active = self.tab == tab;
            let fill = if active { th.accent } else { Color32::TRANSPARENT };
            let fg = if active { th.accent_fg } else { th.muted };
            let btn = egui::Button::new(RichText::new(label).size(12.5).color(fg))
                .fill(fill)
                .stroke(Stroke::NONE)
                .rounding(Rounding::same(th.radius_control))
                .min_size(Vec2::new(0.0, 26.0));
            if child_ui.add(btn).clicked() {
                self.tab = tab;
            }
        }

        child_ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if header_icon_btn(
                ui,
                "×",
                tr(lang, "Свернуть в трей", "Minimize to tray"),
            )
            .clicked()
            {
                self.set_visible(ctx, false);
            }
            if header_icon_btn(
                ui,
                "—",
                tr(lang, "Свернуть в панель задач", "Minimize"),
            )
            .clicked()
            {
                ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
            }
            update_badge_interactive(ui, &self.updater, true, 24.0);
            if hotkey_on {
                ui.add_space(6.0);
                Frame::none()
                    .fill(th.elevated)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(Margin::symmetric(8.0, 3.0))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("Ctrl+Alt+V")
                                .font(FontId::new(10.5, FontFamily::Monospace))
                                .color(th.muted),
                        );
                    });
            }
        });
    }

    fn render_overview_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        tel: &TelemetrySnapshot,
    ) {
        let th = self.theme.tokens;
        let lang = self.current_lang();
        let cfg = self
            .ctrl
            .config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();

        // Hero connection card
        glass_card(ui, |ui| {
            // Dedicated top bar for TUN / System Proxy switcher so it can never be pushed off-screen
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(lang, "ПОДКЛЮЧЕНИЕ", "CONNECTION"))
                        .size(10.5)
                        .color(th.muted)
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if small_pill_btn(
                        ui,
                        tr(lang, "Системный прокси", "System Proxy"),
                        cfg.settings.mode == VpnMode::SystemProxy,
                    )
                    .clicked()
                    {
                        self.switch_mode(VpnMode::SystemProxy);
                    }
                    if small_pill_btn(ui, "TUN", cfg.settings.mode == VpnMode::Tun).clicked() {
                        self.switch_mode(VpnMode::Tun);
                    }
                });
            });

            ui.add_space(10.0);

            ui.horizontal_top(|ui| {
                // Connect / Disconnect button
                let is_connected = matches!(tel.state, ConnectionState::Connected);
                let is_connecting = matches!(tel.state, ConnectionState::Connecting);
                let btn_label = if is_connected {
                    tr(lang, "Отключить", "Disconnect")
                } else if is_connecting {
                    tr(lang, "Подключение...", "Connecting...")
                } else {
                    tr(lang, "Подключить", "Connect")
                };

                let btn_fill = if is_connected { th.elevated } else { th.accent };
                let btn_fg = if is_connected { th.text } else { th.accent_fg };
                let btn_stroke = if is_connected {
                    Stroke::new(1.0_f32, th.border_strong)
                } else {
                    Stroke::NONE
                };

                let conn_btn = egui::Button::new(
                    RichText::new(btn_label).size(13.5).color(btn_fg).strong(),
                )
                .fill(btn_fill)
                .stroke(btn_stroke)
                .rounding(Rounding::same(th.radius_control))
                .min_size(Vec2::new(148.0, 44.0));

                let clicked = ui
                    .allocate_ui_with_layout(
                        Vec2::new(148.0, 44.0),
                        Layout::centered_and_justified(egui::Direction::LeftToRight),
                        |ui| ui.add(conn_btn),
                    )
                    .inner
                    .clicked();
                if clicked {
                    self.toggle_connect();
                }

                ui.add_space(14.0);

                let info_w = ui.available_width().max(180.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(info_w, 0.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_max_width(info_w);
                        if let Some(srv) = cfg.selected_server() {
                            ui.horizontal(|ui| {
                                let mut badges_reserve = 58.0;
                                if !srv.security.is_empty() {
                                    badges_reserve += 68.0;
                                }
                                if srv.ping_ms.is_some() {
                                    badges_reserve += 64.0;
                                }
                                let name_max_w = (ui.available_width() - badges_reserve).max(90.0);
                                truncated_label_capped(
                                    ui,
                                    &srv.name,
                                    RichText::new(&srv.name)
                                        .size(15.0)
                                        .color(th.text)
                                        .strong(),
                                    FontId::new(15.0, FontFamily::Proportional),
                                    name_max_w,
                                    None,
                                );
                                badge_pill(ui, &srv.protocol);
                                if !srv.security.is_empty() {
                                    badge_pill(ui, &srv.security);
                                }
                                if let Some(ms) = srv.ping_ms {
                                    let ping_txt = match lang {
                                        Language::Ru => format!("{} мс", ms),
                                        Language::En => format!("{} ms", ms),
                                    };
                                    Frame::none()
                                        .fill(Color32::from_rgba_unmultiplied(
                                            th.ok.r(),
                                            th.ok.g(),
                                            th.ok.b(),
                                            26,
                                        ))
                                        .stroke(Stroke::new(
                                            1.0_f32,
                                            Color32::from_rgba_unmultiplied(
                                                th.ok.r(),
                                                th.ok.g(),
                                                th.ok.b(),
                                                90,
                                            ),
                                        ))
                                        .rounding(Rounding::same(5.0))
                                        .inner_margin(Margin::symmetric(6.0, 2.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(ping_txt)
                                                    .font(FontId::new(
                                                        10.5,
                                                        FontFamily::Monospace,
                                                    ))
                                                    .color(th.ok),
                                            );
                                        });
                                }
                            });
                            ui.add_space(3.0);
                            let sub_text = match &tel.state {
                                ConnectionState::Connected => format!(
                                    "{} · {}:{} · {}",
                                    tr(lang, "Подключено", "Connected"),
                                    srv.server,
                                    srv.port,
                                    cfg.settings.routing_preset.label_lang(lang)
                                ),
                                ConnectionState::Connecting => tr(
                                    lang,
                                    "Запуск ядра sing-box...",
                                    "Starting sing-box core...",
                                )
                                .to_string(),
                                ConnectionState::Error(e) => {
                                    format!("{}: {}", tr(lang, "Ошибка", "Error"), e)
                                }
                                ConnectionState::Disconnected => format!(
                                    "{} · {}:{}",
                                    tr(lang, "Готов", "Ready"),
                                    srv.server,
                                    srv.port
                                ),
                            };
                            let sub_col = if matches!(tel.state, ConnectionState::Error(_)) {
                                th.danger
                            } else {
                                th.muted
                            };
                            ui.add(
                                egui::Label::new(RichText::new(sub_text).size(12.0).color(sub_col))
                                    .wrap(),
                            );
                            if matches!(tel.state, ConnectionState::Connected) {
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    let is_ok = tel.proxy_delay_ms.is_some()
                                        && !tel.proxy_delay_testing;
                                    let delay_txt = if tel.proxy_delay_testing {
                                        tr(
                                            lang,
                                            "VPN-тест: проверка…",
                                            "VPN probe: testing…",
                                        )
                                        .to_string()
                                    } else {
                                        match (tel.proxy_delay_ms, &tel.proxy_delay_error) {
                                            (Some(ms), _) => match lang {
                                                Language::Ru => format!("VPN-тест: {} мс (OK)", ms),
                                                Language::En => format!("VPN probe: {} ms (OK)", ms),
                                            },
                                            (None, Some(err)) => format!(
                                                "{}: {}",
                                                tr(lang, "VPN-тест", "VPN probe"),
                                                err
                                            ),
                                            (None, None) => {
                                                tr(lang, "VPN-тест: —", "VPN probe: —").to_string()
                                            }
                                        }
                                    };
                                    if is_ok {
                                        ui.label(
                                            RichText::new(delay_txt)
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(th.ok),
                                        );
                                    } else {
                                        let badge_max_w = (ui.available_width() - 96.0).max(110.0);
                                        badge_pill_truncated(
                                            ui,
                                            &delay_txt,
                                            badge_max_w,
                                            tel.proxy_delay_detail.as_deref(),
                                        );
                                    }
                                    if small_pill_btn(
                                        ui,
                                        tr(lang, "Тест VPN", "Test VPN"),
                                        false,
                                    )
                                    .clicked()
                                    {
                                        self.ctrl.send(ControllerCmd::TestProxyDelay);
                                    }
                                });
                            }
                        } else {
                            ui.label(
                                RichText::new(tr(lang, "Сервер не выбран", "No server selected"))
                                    .size(15.0)
                                    .color(th.text)
                                    .strong(),
                            );
                            ui.add_space(3.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "Добавьте подписку или ключ во вкладке Серверы",
                                        "Add a subscription or key in the Servers tab",
                                    ))
                                    .size(12.0)
                                    .color(th.muted),
                                );
                                if small_pill_btn(ui, tr(lang, "Перейти →", "Go →"), false)
                                    .clicked()
                                {
                                    self.tab = Tab::Servers;
                                }
                            });
                        }
                    },
                );
            });

            // CustomOnly zero-proxy-rules notice
            let no_proxy_rules = cfg.settings.routing_preset == RoutingPreset::CustomOnly
                && !cfg
                    .settings
                    .custom_rules
                    .iter()
                    .any(|r| r.enabled && r.action == RuleAction::Proxy);
            if no_proxy_rules {
                ui.add_space(10.0);
                Frame::none()
                    .fill(th.elevated)
                    .stroke(Stroke::new(1.0_f32, th.border_strong))
                    .rounding(Rounding::same(th.radius_control))
                    .inner_margin(Margin::symmetric(10.0, 8.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let text_w = (ui.available_width() - 225.0).max(140.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(text_w, 0.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(tr(
                                                lang,
                                                "Выбран режим «Только свои правила», но нет правил для VPN — весь трафик идёт напрямую",
                                                "Custom Rules mode is active, but no VPN rules exist — all traffic goes direct",
                                            ))
                                            .size(11.5)
                                            .color(th.text),
                                        )
                                        .wrap(),
                                    );
                                },
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if small_pill_btn(
                                    ui,
                                    tr(lang, "Включить «РФ и локалка»", "Enable Smart Split"),
                                    true,
                                )
                                .clicked()
                                {
                                    if let Ok(mut c) = self.ctrl.config.lock() {
                                        c.settings.routing_preset = RoutingPreset::BypassRuAndLan;
                                        c.save();
                                    }
                                    if matches!(tel.state, ConnectionState::Connected) {
                                        self.ctrl.send(ControllerCmd::Reconnect);
                                    }
                                    self.show_toast(tr(
                                        lang,
                                        "Включён режим «РФ и локалка напрямую»",
                                        "Smart Split Routing enabled",
                                    ));
                                }
                            });
                        });
                    });
            }

            // Admin elevation notice if TUN is selected without elevation
            if cfg.settings.mode == VpnMode::Tun && !self.elevated {
                ui.add_space(10.0);
                Frame::none()
                    .fill(th.elevated)
                    .stroke(Stroke::new(1.0_f32, th.border_strong))
                    .rounding(Rounding::same(th.radius_control))
                    .inner_margin(Margin::symmetric(10.0, 8.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let text_w = (ui.available_width() - 165.0).max(140.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(text_w, 0.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(tr(
                                                lang,
                                                "Для режима TUN нужны права администратора (или переключитесь на Системный прокси)",
                                                "TUN mode requires administrator privileges (or switch to System Proxy)",
                                            ))
                                            .size(11.5)
                                            .color(th.muted),
                                        )
                                        .wrap(),
                                    );
                                },
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if small_pill_btn(
                                    ui,
                                    tr(lang, "Запустить от админа", "Relaunch as Admin"),
                                    true,
                                )
                                .clicked()
                                {
                                    self.relaunch_elevated(ctx);
                                }
                            });
                        });
                    });
            }

            // Subscription quota bar if active server belongs to a subscription
            if let Some(sub) = cfg.active_subscription() {
                if let (Some(total), Some(down)) = (sub.total_bytes, sub.download_bytes) {
                    if total > 0 {
                        let used = down.saturating_add(sub.upload_bytes.unwrap_or(0));
                        let frac = (used as f32 / total as f32).clamp(0.0, 1.0);
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            let name_max_w = (ui.available_width() - 220.0).max(90.0);
                            truncated_label_capped(
                                ui,
                                &sub.name,
                                RichText::new(&sub.name)
                                    .size(11.0)
                                    .color(th.muted)
                                    .strong(),
                                FontId::new(11.0, FontFamily::Proportional),
                                name_max_w,
                                None,
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let exp = sub
                                    .expire_timestamp
                                    .filter(|&ts| ts > 0)
                                    .map(|ts| {
                                        format!(
                                            " · {} {}",
                                            tr(lang, "до", "until"),
                                            format_timestamp_date(ts)
                                        )
                                    })
                                    .unwrap_or_default();
                                ui.label(
                                    RichText::new(format!(
                                        "{} / {}{}",
                                        format_bytes(used),
                                        format_bytes(total),
                                        exp
                                    ))
                                    .font(FontId::new(11.0, FontFamily::Monospace))
                                    .color(th.muted),
                                );
                            });
                        });
                        ui.add_space(4.0);
                        progress_bar(ui, frac, 4.0, th.text);
                    }
                }
            }
        });

        ui.add_space(12.0);

        // 4 KPI Cards
        let gap = 10.0;
        let card_w = ((ui.available_width() - gap * 3.0) / 4.0).max(120.0);
        let uptime_secs = tel
            .connected_since
            .map(|i| i.elapsed().as_secs())
            .unwrap_or(0);
        let total_session = tel.session_down.saturating_add(tel.session_up);
        let active_mode_val = match tel.state {
            ConnectionState::Connected | ConnectionState::Connecting => tel.active_mode,
            _ => cfg.settings.mode,
        };
        let active_mode_label = match lang {
            Language::Ru => format!("режим {}", active_mode_val.short_label()),
            Language::En => format!("{} mode", active_mode_val.short_label()),
        };

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            kpi_card(
                ui,
                card_w,
                tr(lang, "СКОРОСТЬ", "SPEED"),
                &format!("↓ {}", format_speed(tel.down_bps)),
                &format!("↑ {}", format_speed(tel.up_bps)),
            );
            kpi_card(
                ui,
                card_w,
                tr(lang, "ЗА СЕССИЮ", "SESSION"),
                &format_bytes(total_session),
                &format!(
                    "↓ {} · ↑ {}",
                    format_bytes(tel.session_down),
                    format_bytes(tel.session_up)
                ),
            );
            kpi_card(
                ui,
                card_w,
                tr(lang, "СОЕДИНЕНИЯ", "CONNECTIONS"),
                &tel.active_connections.len().to_string(),
                &match lang {
                    Language::Ru => format!("приложений: {}", tel.app_stats.len()),
                    Language::En => format!("{} active apps", tel.app_stats.len()),
                },
            );
            let uptime_str = if matches!(tel.state, ConnectionState::Connected) {
                format_uptime(uptime_secs)
            } else {
                "—".to_string()
            };
            kpi_card(
                ui,
                card_w,
                tr(lang, "АПТАЙМ", "UPTIME"),
                &uptime_str,
                &active_mode_label,
            );
        });

        ui.add_space(12.0);

        // Live speed chart (60s)
        glass_card(ui, |ui| {
            let peak_bps = tel
                .speed_history
                .iter()
                .map(|&(d, u)| d.max(u))
                .max()
                .unwrap_or(0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "СКОРОСТЬ · ПОСЛЕДНИЕ 60 СЕКУНД",
                        "SPEED · LAST 60 SECONDS",
                    ))
                    .size(10.5)
                    .color(th.muted)
                    .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{}: {}",
                            tr(lang, "пик", "peak"),
                            format_speed(peak_bps)
                        ))
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(th.muted),
                    );
                });
            });
            ui.add_space(10.0);
            render_speed_chart(ui, &tel.speed_history, 108.0);
        });

        ui.add_space(12.0);

        // Bottom 2-column row: TOP APPS NOW (left ~64%) | TRAFFIC SPLIT (right ~36%)
        let total_w = ui.available_width();
        let left_w = ((total_w - gap) * 0.64).max(260.0);
        let right_w = (total_w - gap - left_w).max(180.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            // Left: Top apps now
            ui.allocate_ui_with_layout(
                Vec2::new(left_w, 0.0),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.set_min_width(left_w);
                    ui.set_max_width(left_w);
                    glass_card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "ТОП ПРИЛОЖЕНИЙ СЕЙЧАС",
                                    "TOP APPS NOW",
                                ))
                                .size(10.5)
                                .color(th.muted)
                                .strong(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if small_pill_btn(
                                    ui,
                                    tr(lang, "Весь трафик →", "All traffic →"),
                                    false,
                                )
                                .clicked()
                                {
                                    self.tab = Tab::Traffic;
                                }
                            });
                        });
                        ui.add_space(10.0);

                        if tel.app_stats.is_empty() {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "Подключите VPN, чтобы видеть куда уходит трафик по приложениям",
                                    "Connect VPN to see per-app traffic breakdown",
                                ))
                                .size(12.0)
                                .color(th.muted),
                            );
                        } else {
                            let max_bytes = tel
                                .app_stats
                                .iter()
                                .map(|a| a.total())
                                .max()
                                .unwrap_or(1)
                                .max(1);
                            for (idx, app) in tel.app_stats.iter().take(4).enumerate() {
                                if idx > 0 {
                                    ui.add_space(8.0);
                                }
                                let is_proxy = app.proxy_bytes >= app.direct_bytes;
                                let route_tag = if is_proxy { "PROXY" } else { "DIRECT" };
                                let bar_col = if is_proxy { th.text } else { th.muted };
                                let frac =
                                    (app.total() as f32 / max_bytes as f32).clamp(0.03, 1.0);

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.label(
                                        RichText::new(format!("{:02}", idx + 1))
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(th.muted),
                                    );
                                    let name_w = 110.0_f32;
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(name_w, 18.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            truncated_label_capped(
                                                ui,
                                                &app.exe_name,
                                                RichText::new(&app.exe_name)
                                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                                    .color(th.text),
                                                FontId::new(12.0, FontFamily::Monospace),
                                                name_w,
                                                None,
                                            );
                                        },
                                    );
                                    badge_pill(ui, route_tag);
                                    let bytes_w = 68.0_f32;
                                    let bar_w = (ui.available_width() - bytes_w - 8.0).max(40.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(bar_w, 18.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            progress_bar(ui, frac, 4.5, bar_col);
                                        },
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(format_bytes(app.total()))
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(th.text),
                                        );
                                    });
                                });
                            }
                        }
                    });
                },
            );

            // Right: Traffic split
            ui.allocate_ui_with_layout(
                Vec2::new(right_w, 0.0),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.set_min_width(right_w);
                    ui.set_max_width(right_w);
                    glass_card(ui, |ui| {
                        let p_bytes = tel.proxy_bytes_total;
                        let d_bytes = tel.direct_bytes_total;
                        let sum = p_bytes.saturating_add(d_bytes);
                        let (p_pct, d_pct) = if sum > 0 {
                            let pp = ((p_bytes as f64 / sum as f64) * 100.0).round() as u64;
                            (pp, 100u64.saturating_sub(pp))
                        } else {
                            (0, 0)
                        };

                        ui.label(
                            RichText::new(tr(
                                lang,
                                "РАСПРЕДЕЛЕНИЕ ТРАФИКА",
                                "TRAFFIC SPLIT",
                            ))
                            .size(10.5)
                            .color(th.muted)
                            .strong(),
                        );
                        ui.add_space(12.0);
                        render_split_bar(ui, p_bytes, d_bytes);
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("Proxy {}%", p_pct))
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(th.text),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("Direct {}%", d_pct))
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(th.muted),
                                );
                            });
                        });
                        ui.add_space(18.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(cfg.settings.routing_preset.description_lang(lang))
                                    .size(11.0)
                                    .color(th.muted),
                            )
                            .wrap(),
                        );
                    });
                },
            );
        });
    }

    fn render_servers_tab(&mut self, ui: &mut egui::Ui, tel: &TelemetrySnapshot) {
        let th = self.theme.tokens;
        let is_refreshing = self.ctrl.busy_sub_refresh.load(Ordering::Relaxed);
        let is_pinging = self.ctrl.busy_ping.load(Ordering::Relaxed);

        // Import card
        glass_card(ui, |ui| {
            ui.label(
                RichText::new("ДОБАВИТЬ ПОДПИСКУ ИЛИ КЛЮЧ")
                    .size(10.5)
                    .color(th.muted)
                    .strong(),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let edit = egui::TextEdit::singleline(&mut self.import_input)
                    .hint_text("https://... или vless://, vmess://, trojan://, hy2://, ss://")
                    .desired_width((ui.available_width() - 310.0).max(150.0));
                let resp = ui.add(edit);
                if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    let txt = self.import_input.clone();
                    self.import_text(&txt);
                }

                if mono_button(ui, "Добавить").clicked() {
                    let txt = self.import_input.clone();
                    self.import_text(&txt);
                }
                if mono_button(ui, "Из буфера").clicked() {
                    if let Some(clip) = get_clipboard_text() {
                        self.import_text(&clip);
                    } else {
                        self.show_toast("Буфер обмена пуст");
                    }
                }
                let ref_lbl = if is_refreshing { "Обновление..." } else { "Обновить все" };
                if mono_button(ui, ref_lbl).clicked() && !is_refreshing {
                    self.ctrl.send(ControllerCmd::RefreshAllSubscriptions);
                }
            });
        });

        let cfg = self
            .ctrl
            .config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();

        // Subscriptions list
        if !cfg.subscriptions.is_empty() {
            ui.add_space(12.0);
            let mut toggle_hwid_sub: Option<String> = None;
            let mut remove_sub: Option<String> = None;
            let mut refresh_sub: Option<String> = None;

            for sub in &cfg.subscriptions {
                let srv_count = cfg
                    .servers
                    .iter()
                    .filter(|s| s.subscription_id.as_deref() == Some(&sub.id))
                    .count();

                glass_card(ui, |ui| {
                    ui.horizontal(|ui| {
                        let name_max_w = (ui.available_width() - 255.0).max(110.0);
                        truncated_label_capped(
                            ui,
                            &sub.name,
                            RichText::new(&sub.name)
                                .size(13.5)
                                .color(th.text)
                                .strong(),
                            FontId::new(13.5, FontFamily::Proportional),
                            name_max_w,
                            None,
                        );
                        badge_pill(ui, &format!("{} серв.", srv_count));

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if small_pill_btn(ui, "×", false).clicked() {
                                remove_sub = Some(sub.id.clone());
                            }
                            if small_pill_btn(ui, "Обновить", false).clicked() && !is_refreshing {
                                refresh_sub = Some(sub.id.clone());
                            }
                            let mut hwid_on = sub.send_hwid;
                            if ui
                                .checkbox(&mut hwid_on, RichText::new("HWID").size(11.0))
                                .on_hover_text("Отправлять идентификатор ПК (x-hwid) при загрузке подписки")
                                .changed()
                            {
                                toggle_hwid_sub = Some(sub.id.clone());
                            }
                        });
                    });

                    if let (Some(total), Some(down)) = (sub.total_bytes, sub.download_bytes) {
                        if total > 0 {
                            let used = down.saturating_add(sub.upload_bytes.unwrap_or(0));
                            let exp = sub
                                .expire_timestamp
                                .filter(|&ts| ts > 0)
                                .map(|ts| format!(" · до {}", format_timestamp_date(ts)))
                                .unwrap_or_default();
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "{} / {}{}",
                                    format_bytes(used),
                                    format_bytes(total),
                                    exp
                                ))
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(th.muted),
                            );
                        }
                    }

                    if let Some(ref err) = sub.last_error {
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(RichText::new(err).size(11.5).color(th.danger))
                                .wrap(),
                        );
                    } else if let Some(ref warn) = sub.hwid_warning {
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("Ответ провайдера: {}", warn))
                                    .size(11.5)
                                    .color(th.muted),
                            )
                            .wrap(),
                        );
                    }
                });
                ui.add_space(8.0);
            }

            if let Some(sid) = toggle_hwid_sub {
                if let Ok(mut c) = self.ctrl.config.lock() {
                    if let Some(sub) = c.subscriptions.iter_mut().find(|s| s.id == sid) {
                        sub.send_hwid = !sub.send_hwid;
                    }
                    c.save();
                }
            }
            if let Some(sid) = refresh_sub {
                self.ctrl.send(ControllerCmd::RefreshSubscription(sid));
            }
            if let Some(sid) = remove_sub {
                let mut active_deleted = false;
                let mut has_replacement = false;
                if let Ok(mut c) = self.ctrl.config.lock() {
                    let was_selected_in_sub = c
                        .selected_server()
                        .map(|s| s.subscription_id.as_deref() == Some(&sid))
                        .unwrap_or(false);
                    c.subscriptions.retain(|s| s.id != sid);
                    c.servers.retain(|s| s.subscription_id.as_deref() != Some(&sid));
                    if c.selected_server().is_none() {
                        c.selected_server_id = c.servers.first().map(|s| s.id.clone());
                    }
                    if was_selected_in_sub {
                        active_deleted = true;
                        has_replacement = c.selected_server().is_some();
                    }
                    c.save();
                }
                if active_deleted
                    && matches!(
                        tel.state,
                        ConnectionState::Connected | ConnectionState::Connecting
                    )
                {
                    if has_replacement {
                        self.ctrl.send(ControllerCmd::Reconnect);
                    } else {
                        self.ctrl.send(ControllerCmd::Disconnect);
                    }
                }
                self.show_toast("Подписка удалена");
            }
        }

        ui.add_space(4.0);

        // Server list card
        glass_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("СЕРВЕРЫ ({})", cfg.servers.len()))
                        .size(10.5)
                        .color(th.muted)
                        .strong(),
                );
                ui.add_space(6.0);
                let search_w = (ui.available_width() - 245.0).clamp(110.0, 180.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.server_search)
                        .hint_text("Поиск...")
                        .desired_width(search_w),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let ping_lbl = if is_pinging { "Пингуем..." } else { "Пинг всех" };
                    if small_pill_btn(ui, ping_lbl, false).clicked() && !is_pinging {
                        self.ctrl.send(ControllerCmd::TestPingAll);
                    }
                    if small_pill_btn(ui, "По пингу", self.server_sort == ServerSort::Ping).clicked()
                    {
                        self.server_sort = ServerSort::Ping;
                        if !is_pinging && cfg.servers.iter().all(|s| s.ping_ms.is_none()) {
                            self.ctrl.send(ControllerCmd::TestPingAll);
                        }
                    }
                    if small_pill_btn(ui, "Список", self.server_sort == ServerSort::Order).clicked()
                    {
                        self.server_sort = ServerSort::Order;
                    }
                });
            });
            ui.add_space(10.0);

            let q = self.server_search.trim().to_lowercase();
            let mut list: Vec<_> = cfg
                .servers
                .iter()
                .filter(|s| {
                    q.is_empty()
                        || s.name.to_lowercase().contains(&q)
                        || s.protocol.to_lowercase().contains(&q)
                        || s.server.to_lowercase().contains(&q)
                })
                .cloned()
                .collect();

            if self.server_sort == ServerSort::Ping {
                list.sort_by_key(|s| (!s.favorite, s.ping_ms.unwrap_or(99_999)));
            } else {
                list.sort_by_key(|s| !s.favorite);
            }

            if list.is_empty() {
                ui.label(
                    RichText::new("Список серверов пуст")
                        .size(12.0)
                        .color(th.muted),
                );
            } else {
                let mut select_id: Option<String> = None;
                let mut fav_id: Option<String> = None;
                let mut ping_id: Option<String> = None;
                let mut del_id: Option<String> = None;

                for srv in &list {
                    let is_sel = cfg.selected_server_id.as_deref() == Some(&srv.id);
                    let row_fill = if is_sel { th.elevated } else { th.surface };
                    let row_stroke = if is_sel { th.border_strong } else { th.border };

                    ui.push_id(&srv.id, |ui| {
                        Frame::none()
                            .fill(row_fill)
                            .stroke(Stroke::new(1.0_f32, row_stroke))
                            .rounding(Rounding::same(th.radius_control))
                            .inner_margin(Margin::symmetric(12.0, 9.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let fav_txt = if srv.favorite { "★" } else { "☆" };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(fav_txt).size(13.0).color(
                                                    if srv.favorite {
                                                        th.text
                                                    } else {
                                                        th.muted
                                                    },
                                                ),
                                            )
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::NONE),
                                        )
                                        .clicked()
                                    {
                                        fav_id = Some(srv.id.clone());
                                    }

                                    let left_w = (ui.available_width() - 125.0).max(160.0);
                                    let info_resp = ui
                                        .allocate_ui_with_layout(
                                            Vec2::new(left_w, 22.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                let mut badges_w = 104.0;
                                                if !srv.security.is_empty() {
                                                    badges_w += 64.0;
                                                }
                                                let name_max_w =
                                                    (ui.available_width() - badges_w).max(80.0);
                                                truncated_label_capped(
                                                    ui,
                                                    &srv.name,
                                                    RichText::new(&srv.name).size(13.0).color(
                                                        if is_sel {
                                                            th.text
                                                        } else {
                                                            th.muted
                                                        },
                                                    ),
                                                    FontId::new(13.0, FontFamily::Proportional),
                                                    name_max_w,
                                                    None,
                                                );
                                                badge_pill(ui, &srv.protocol);
                                                if !srv.security.is_empty() {
                                                    badge_pill(ui, &srv.security);
                                                }
                                                badge_pill(ui, &srv.transport);
                                            },
                                        )
                                        .response;

                                    if ui
                                        .interact(
                                            info_resp.rect,
                                            ui.id().with("srv_select"),
                                            Sense::click(),
                                        )
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        select_id = Some(srv.id.clone());
                                    }

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if small_pill_btn(ui, "×", false).clicked() {
                                            del_id = Some(srv.id.clone());
                                        }
                                        let ping_txt = match (srv.ping_ms, srv.ping_failed) {
                                            (Some(ms), _) => format!("{} мс", ms),
                                            (None, true) => "таймаут".to_string(),
                                            (None, false) if is_pinging => "...".to_string(),
                                            (None, false) => "пинг".to_string(),
                                        };
                                        if small_pill_btn(ui, &ping_txt, false).clicked() {
                                            ping_id = Some(srv.id.clone());
                                        }
                                        if is_sel {
                                            let dot_col = if matches!(tel.state, ConnectionState::Connected) {
                                                th.ok
                                            } else {
                                                th.accent
                                            };
                                            ui.label(RichText::new("●").size(10.0).color(dot_col));
                                        }
                                    });
                                });
                            });
                    });
                    ui.add_space(6.0);
                }

                if let Some(id) = fav_id {
                    if let Ok(mut c) = self.ctrl.config.lock() {
                        if let Some(s) = c.servers.iter_mut().find(|x| x.id == id) {
                            s.favorite = !s.favorite;
                        }
                        c.save();
                    }
                }
                if let Some(id) = ping_id {
                    self.ctrl.send(ControllerCmd::TestPingOne(id));
                }
                if let Some(id) = del_id {
                    let mut active_deleted = false;
                    let mut has_replacement = false;
                    if let Ok(mut c) = self.ctrl.config.lock() {
                        let was_selected = c.selected_server_id.as_deref() == Some(&id);
                        c.servers.retain(|x| x.id != id);
                        if was_selected {
                            c.selected_server_id = c.servers.first().map(|x| x.id.clone());
                            active_deleted = true;
                            has_replacement = c.selected_server().is_some();
                        }
                        c.save();
                    }
                    if active_deleted
                        && matches!(
                            tel.state,
                            ConnectionState::Connected | ConnectionState::Connecting
                        )
                    {
                        if has_replacement {
                            self.ctrl.send(ControllerCmd::Reconnect);
                        } else {
                            self.ctrl.send(ControllerCmd::Disconnect);
                        }
                    }
                }
                if let Some(id) = select_id {
                    let changed = if let Ok(mut c) = self.ctrl.config.lock() {
                        let ch = c.selected_server_id.as_deref() != Some(&id);
                        c.selected_server_id = Some(id);
                        c.save();
                        ch
                    } else {
                        false
                    };
                    if changed
                        && matches!(
                            tel.state,
                            ConnectionState::Connected | ConnectionState::Connecting
                        )
                    {
                        self.ctrl.send(ControllerCmd::Reconnect);
                    }
                }
            }
        });
    }

    fn render_traffic_tab(&mut self, ui: &mut egui::Ui, tel: &TelemetrySnapshot) {
        let th = self.theme.tokens;
        glass_card(ui, |ui| {
            let narrow = ui.available_width() < 700.0;
            ui.horizontal(|ui| {
                if small_pill_btn(
                    ui,
                    "Приложения",
                    self.traffic_tab == TrafficSubTab::Apps,
                )
                .clicked()
                {
                    self.traffic_tab = TrafficSubTab::Apps;
                }
                if small_pill_btn(ui, "Домены", self.traffic_tab == TrafficSubTab::Domains)
                    .clicked()
                {
                    self.traffic_tab = TrafficSubTab::Domains;
                }
                if small_pill_btn(
                    ui,
                    &format!("Соединения ({})", tel.active_connections.len()),
                    self.traffic_tab == TrafficSubTab::Connections,
                )
                .clicked()
                {
                    self.traffic_tab = TrafficSubTab::Connections;
                }
                if small_pill_btn(ui, "Логи", self.traffic_tab == TrafficSubTab::Logs).clicked() {
                    self.traffic_tab = TrafficSubTab::Logs;
                }

                if self.traffic_tab == TrafficSubTab::Logs {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if small_pill_btn(ui, "Очистить", false).clicked() {
                            if let Ok(mut t) = self.ctrl.telemetry.lock() {
                                t.logs.clear();
                            }
                        }
                        if small_pill_btn(ui, "Копировать", false).clicked() {
                            let text: String =
                                tel.logs.iter().cloned().collect::<Vec<_>>().join("\n");
                            ui.ctx().copy_text(text);
                            self.show_toast("Логи скопированы");
                        }
                    });
                } else if !narrow {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if small_pill_btn(ui, "Direct", self.route_filter == RouteFilter::Direct)
                            .clicked()
                        {
                            self.route_filter = RouteFilter::Direct;
                        }
                        if small_pill_btn(ui, "Proxy", self.route_filter == RouteFilter::Proxy)
                            .clicked()
                        {
                            self.route_filter = RouteFilter::Proxy;
                        }
                        if small_pill_btn(ui, "Все", self.route_filter == RouteFilter::All)
                            .clicked()
                        {
                            self.route_filter = RouteFilter::All;
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut self.traffic_search)
                                .hint_text("Фильтр...")
                                .desired_width(140.0),
                        );
                    });
                }
            });

            if narrow && self.traffic_tab != TrafficSubTab::Logs {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let search_w = (ui.available_width() - 180.0).max(120.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.traffic_search)
                            .hint_text("Фильтр...")
                            .desired_width(search_w),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if small_pill_btn(ui, "Direct", self.route_filter == RouteFilter::Direct)
                            .clicked()
                        {
                            self.route_filter = RouteFilter::Direct;
                        }
                        if small_pill_btn(ui, "Proxy", self.route_filter == RouteFilter::Proxy)
                            .clicked()
                        {
                            self.route_filter = RouteFilter::Proxy;
                        }
                        if small_pill_btn(ui, "Все", self.route_filter == RouteFilter::All)
                            .clicked()
                        {
                            self.route_filter = RouteFilter::All;
                        }
                    });
                });
            }
        });

        ui.add_space(12.0);
        let q = self.traffic_search.trim().to_lowercase();

        match self.traffic_tab {
            TrafficSubTab::Apps => {
                let mut rule_req: Option<(String, RuleAction)> = None;
                glass_card(ui, |ui| {
                    let filtered: Vec<_> = tel
                        .app_stats
                        .iter()
                        .filter(|a| q.is_empty() || a.exe_name.to_lowercase().contains(&q))
                        .filter(|a| match self.route_filter {
                            RouteFilter::All => true,
                            RouteFilter::Proxy => a.proxy_bytes > 0,
                            RouteFilter::Direct => a.direct_bytes > 0,
                        })
                        .collect();

                    if filtered.is_empty() {
                        ui.label(
                            RichText::new("Нет данных по трафику приложений")
                                .size(12.0)
                                .color(th.muted),
                        );
                    } else {
                        let max_b = filtered.iter().map(|a| a.total()).max().unwrap_or(1).max(1);
                        for (idx, app) in filtered.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(10.0);
                            }
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{:02}", idx + 1))
                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                        .color(th.muted),
                                );
                                let mut reserve = 230.0;
                                if app.active_conns > 0 {
                                    reserve += 58.0;
                                }
                                if app.proxy_bytes > 0 {
                                    reserve += 110.0;
                                }
                                if app.direct_bytes > 0 {
                                    reserve += 115.0;
                                }
                                let name_max_w = (ui.available_width() - reserve).max(80.0);
                                truncated_label_capped(
                                    ui,
                                    &app.exe_name,
                                    RichText::new(&app.exe_name)
                                        .size(13.0)
                                        .color(th.text),
                                    FontId::new(13.0, FontFamily::Proportional),
                                    name_max_w,
                                    None,
                                );
                                if app.active_conns > 0 {
                                    badge_pill(ui, &format!("{} акт.", app.active_conns));
                                }
                                if app.proxy_bytes > 0 {
                                    badge_pill(
                                        ui,
                                        &format!("PROXY {}", format_bytes(app.proxy_bytes)),
                                    );
                                }
                                if app.direct_bytes > 0 {
                                    badge_pill(
                                        ui,
                                        &format!("DIRECT {}", format_bytes(app.direct_bytes)),
                                    );
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if small_pill_btn(ui, "→ Proxy", false).clicked() {
                                        rule_req = Some((app.exe_name.clone(), RuleAction::Proxy));
                                    }
                                    if small_pill_btn(ui, "→ Direct", false).clicked() {
                                        rule_req =
                                            Some((app.exe_name.clone(), RuleAction::Direct));
                                    }
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(format_bytes(app.total()))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(th.text),
                                    );
                                });
                            });
                            ui.add_space(4.0);
                            let frac = (app.total() as f32 / max_b as f32).clamp(0.015, 1.0);
                            progress_bar(ui, frac, 4.0, th.text);
                        }
                    }
                });
                if let Some((proc_name, act)) = rule_req {
                    self.add_quick_rule(RuleTarget::ProcessName, proc_name, act);
                }
            }
            TrafficSubTab::Domains => {
                let mut rule_req: Option<(String, RuleAction)> = None;
                glass_card(ui, |ui| {
                    let filtered: Vec<_> = tel
                        .domain_stats
                        .iter()
                        .filter(|d| q.is_empty() || d.host.to_lowercase().contains(&q))
                        .filter(|d| match self.route_filter {
                            RouteFilter::All => true,
                            RouteFilter::Proxy => d.proxy_bytes > 0,
                            RouteFilter::Direct => d.direct_bytes > 0,
                        })
                        .take(80)
                        .collect();

                    if filtered.is_empty() {
                        ui.label(
                            RichText::new("Нет данных по доменам")
                                .size(12.0)
                                .color(th.muted),
                        );
                    } else {
                        let max_b = filtered.iter().map(|d| d.total()).max().unwrap_or(1).max(1);
                        for (idx, dom) in filtered.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(9.0);
                            }
                            ui.horizontal(|ui| {
                                let host_max_w = (ui.available_width() - 355.0).max(110.0);
                                truncated_label_capped(
                                    ui,
                                    &dom.host,
                                    RichText::new(&dom.host)
                                        .font(FontId::new(12.5, FontFamily::Monospace))
                                        .color(th.text),
                                    FontId::new(12.5, FontFamily::Monospace),
                                    host_max_w,
                                    None,
                                );
                                badge_pill(ui, &dom.last_outbound.to_uppercase());
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if small_pill_btn(ui, "× Block", false).clicked() {
                                        rule_req = Some((dom.host.clone(), RuleAction::Block));
                                    }
                                    if small_pill_btn(ui, "→ Proxy", false).clicked() {
                                        rule_req = Some((dom.host.clone(), RuleAction::Proxy));
                                    }
                                    if small_pill_btn(ui, "→ Direct", false).clicked() {
                                        rule_req = Some((dom.host.clone(), RuleAction::Direct));
                                    }
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(format_bytes(dom.total()))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(th.text),
                                    );
                                });
                            });
                            ui.add_space(4.0);
                            let frac = (dom.total() as f32 / max_b as f32).clamp(0.015, 1.0);
                            progress_bar(ui, frac, 3.5, th.muted);
                        }
                    }
                });
                if let Some((host, act)) = rule_req {
                    let clean_host = host.trim().trim_matches(['[', ']']);
                    match clean_host.parse::<IpAddr>() {
                        Ok(IpAddr::V4(ip)) => {
                            self.add_quick_rule(RuleTarget::IpCidr, format!("{}/32", ip), act);
                        }
                        Ok(IpAddr::V6(ip)) => {
                            self.add_quick_rule(RuleTarget::IpCidr, format!("{}/128", ip), act);
                        }
                        Err(_) => {
                            self.add_quick_rule(RuleTarget::DomainSuffix, host, act);
                        }
                    }
                }
            }
            TrafficSubTab::Connections => {
                glass_card(ui, |ui| {
                    let filtered: Vec<_> = tel
                        .active_connections
                        .iter()
                        .filter(|c| {
                            q.is_empty()
                                || c.process.to_lowercase().contains(&q)
                                || c.host.to_lowercase().contains(&q)
                        })
                        .filter(|c| match self.route_filter {
                            RouteFilter::All => true,
                            RouteFilter::Proxy => c.outbound != "direct",
                            RouteFilter::Direct => c.outbound == "direct",
                        })
                        .take(100)
                        .collect();

                    if filtered.is_empty() {
                        ui.label(
                            RichText::new("Нет активных соединений")
                                .size(12.0)
                                .color(th.muted),
                        );
                    } else {
                        for (idx, c) in filtered.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(6.0);
                            }
                            ui.horizontal(|ui| {
                                truncated_label_capped(
                                    ui,
                                    &c.process,
                                    RichText::new(&c.process).size(12.0).color(th.text),
                                    FontId::new(12.0, FontFamily::Proportional),
                                    120.0,
                                    None,
                                );
                                let endpoint = format!("{}:{}", c.host, c.destination_port);
                                let endpoint_max_w = (ui.available_width() - 245.0).max(110.0);
                                truncated_label_capped(
                                    ui,
                                    &endpoint,
                                    RichText::new(&endpoint)
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(th.muted),
                                    FontId::new(11.5, FontFamily::Monospace),
                                    endpoint_max_w,
                                    None,
                                );
                                badge_pill(ui, &c.outbound.to_uppercase());
                                badge_pill(ui, &c.network);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "↓ {} ↑ {}",
                                            format_bytes(c.download),
                                            format_bytes(c.upload)
                                        ))
                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                        .color(th.muted),
                                    );
                                });
                            });
                        }
                    }
                });
            }
            TrafficSubTab::Logs => {
                glass_card(ui, |ui| {
                    if tel.logs.is_empty() {
                        ui.label(
                            RichText::new("Логи ядра sing-box появятся после подключения")
                                .size(12.0)
                                .color(th.muted),
                        );
                    } else {
                        for line in tel.logs.iter().rev() {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(line)
                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                        .color(th.muted),
                                )
                                .wrap(),
                            );
                        }
                    }
                });
            }
        }
    }

    fn render_routing_tab(&mut self, ui: &mut egui::Ui, tel: &TelemetrySnapshot) {
        let th = self.theme.tokens;
        let cfg = self
            .ctrl
            .config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();

        // Preset cards
        glass_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("РЕЖИМ МАРШРУТИЗАЦИИ")
                        .size(10.5)
                        .color(th.muted)
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if matches!(tel.state, ConnectionState::Connected)
                        && small_pill_btn(ui, "Применить сейчас", true).clicked()
                    {
                        self.ctrl.send(ControllerCmd::Reconnect);
                        self.show_toast("Переподключаемся с новыми правилами...");
                    }
                });
            });
            ui.add_space(10.0);

            let presets = [
                RoutingPreset::Global,
                RoutingPreset::BypassRuAndLan,
                RoutingPreset::CustomOnly,
            ];
            let gap = 10.0;
            let cw = ((ui.available_width() - gap * 2.0) / 3.0).max(160.0);
            let mut chosen: Option<RoutingPreset> = None;

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (idx, p) in presets.into_iter().enumerate() {
                    let active = cfg.settings.routing_preset == p;
                    ui.push_id(("preset_card", idx), |ui| {
                        let resp = Frame::none()
                            .fill(if active { th.elevated } else { th.bg })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if active { th.text } else { th.border },
                            ))
                            .rounding(Rounding::same(th.radius_control))
                            .inner_margin(Margin::symmetric(12.0, 10.0))
                            .show(ui, |ui| {
                                ui.set_min_width((cw - 26.0).max(100.0));
                                ui.set_max_width((cw - 26.0).max(100.0));
                                ui.vertical(|ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(p.label())
                                                .size(13.0)
                                                .color(th.text)
                                                .strong(),
                                        )
                                        .wrap(),
                                    );
                                    ui.add_space(4.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(p.description())
                                                .size(11.0)
                                                .color(th.muted),
                                        )
                                        .wrap(),
                                    );
                                });
                            })
                            .response;
                        if ui
                            .interact(
                                resp.rect,
                                ui.id().with("preset_click"),
                                Sense::click(),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            chosen = Some(p);
                        }
                    });
                }
            });

            if let Some(p) = chosen {
                if let Ok(mut c) = self.ctrl.config.lock() {
                    if c.settings.routing_preset != p {
                        c.settings.routing_preset = p;
                        c.save();
                        if matches!(tel.state, ConnectionState::Connected) {
                            self.ctrl.send(ControllerCmd::Reconnect);
                        }
                    }
                }
            }
        });

        ui.add_space(12.0);

        // Quick everyday app chips
        glass_card(ui, |ui| {
            ui.label(
                RichText::new("БЫСТРЫЕ ПРАВИЛА ДЛЯ ПРОГРАММ")
                    .size(10.5)
                    .color(th.muted)
                    .strong(),
            );
            ui.add_space(8.0);
            let quick_apps = [
                ("CS2 → Direct", "cs2.exe", RuleAction::Direct),
                ("Steam → Direct", "steam.exe", RuleAction::Direct),
                ("qBittorrent → Direct", "qbittorrent.exe", RuleAction::Direct),
                ("Discord → Proxy", "Discord.exe", RuleAction::Proxy),
                ("Spotify → Proxy", "Spotify.exe", RuleAction::Proxy),
                ("Telegram → Proxy", "Telegram.exe", RuleAction::Proxy),
            ];
            let mut toggle_quick: Option<(&'static str, RuleAction)> = None;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                for (label, exe, act) in quick_apps {
                    let is_active = cfg.settings.custom_rules.iter().any(|r| {
                        r.enabled
                            && r.target == RuleTarget::ProcessName
                            && r.value.eq_ignore_ascii_case(exe)
                            && r.action == act
                    });
                    if small_pill_btn(ui, label, is_active).clicked() {
                        toggle_quick = Some((exe, act));
                    }
                }
            });
            if let Some((exe, act)) = toggle_quick {
                let already = cfg.settings.custom_rules.iter().any(|r| {
                    r.enabled
                        && r.target == RuleTarget::ProcessName
                        && r.value.eq_ignore_ascii_case(exe)
                        && r.action == act
                });
                if already {
                    if let Ok(mut c) = self.ctrl.config.lock() {
                        c.settings.custom_rules.retain(|r| {
                            !(r.target == RuleTarget::ProcessName
                                && r.value.eq_ignore_ascii_case(exe))
                        });
                        c.save();
                    }
                    self.show_toast(format!("Правило удалено: {}", exe));
                    if matches!(tel.state, ConnectionState::Connected) {
                        self.ctrl.send(ControllerCmd::Reconnect);
                    }
                } else {
                    self.add_quick_rule(RuleTarget::ProcessName, exe.to_string(), act);
                }
            }
        });

        ui.add_space(12.0);

        // Add rule card
        glass_card(ui, |ui| {
            ui.label(
                RichText::new("СВОИ ПРАВИЛА")
                    .size(10.5)
                    .color(th.muted)
                    .strong(),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("rule_target_cb")
                    .selected_text(self.new_rule_target.label())
                    .width(120.0)
                    .show_ui(ui, |ui| {
                        for t in RuleTarget::ALL {
                            ui.selectable_value(&mut self.new_rule_target, t, t.label());
                        }
                    });

                let hint = match self.new_rule_target {
                    RuleTarget::DomainSuffix => "например: youtube.com или .ru",
                    RuleTarget::DomainKeyword => "например: google",
                    RuleTarget::ProcessName => "например: cs2.exe или telegram.exe",
                    RuleTarget::IpCidr => "например: 192.168.1.0/24",
                };
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_rule_value)
                        .hint_text(hint)
                        .desired_width((ui.available_width() - 210.0).max(120.0)),
                );

                egui::ComboBox::from_id_salt("rule_action_cb")
                    .selected_text(self.new_rule_action.label())
                    .width(85.0)
                    .show_ui(ui, |ui| {
                        for a in RuleAction::ALL {
                            ui.selectable_value(&mut self.new_rule_action, a, a.label());
                        }
                    });

                if mono_button(ui, "Добавить").clicked() {
                    let val = self.new_rule_value.clone();
                    let t = self.new_rule_target;
                    let a = self.new_rule_action;
                    if self.add_quick_rule(t, val, a) {
                        self.new_rule_value.clear();
                    }
                }
            });

            ui.add_space(12.0);

            if cfg.settings.custom_rules.is_empty() {
                ui.label(
                    RichText::new("Правил пока нет. Можно также добавлять их в 1 клик из вкладки Трафик.")
                        .size(12.0)
                        .color(th.muted),
                );
            } else {
                let mut toggle_id: Option<String> = None;
                let mut delete_id: Option<String> = None;
                let mut move_req: Option<(usize, isize)> = None;
                let total_rules = cfg.settings.custom_rules.len();

                for (idx, rule) in cfg.settings.custom_rules.iter().enumerate() {
                    Frame::none()
                        .fill(th.elevated)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .rounding(Rounding::same(th.radius_control))
                        .inner_margin(Margin::symmetric(10.0, 7.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let mut en = rule.enabled;
                                if ui.checkbox(&mut en, "").changed() {
                                    toggle_id = Some(rule.id.clone());
                                }
                                badge_pill(ui, rule.target.label());
                                let val_max_w = (ui.available_width() - 155.0).max(90.0);
                                truncated_label_capped(
                                    ui,
                                    &rule.value,
                                    RichText::new(&rule.value)
                                        .font(FontId::new(12.5, FontFamily::Monospace))
                                        .color(if rule.enabled {
                                            th.text
                                        } else {
                                            th.muted
                                        }),
                                    FontId::new(12.5, FontFamily::Monospace),
                                    val_max_w,
                                    None,
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if small_pill_btn(ui, "×", false).clicked() {
                                        delete_id = Some(rule.id.clone());
                                    }
                                    if idx + 1 < total_rules
                                        && small_pill_btn(ui, "↓", false)
                                            .on_hover_text("Опустить ниже по приоритету")
                                            .clicked()
                                    {
                                        move_req = Some((idx, 1));
                                    }
                                    if idx > 0
                                        && small_pill_btn(ui, "↑", false)
                                            .on_hover_text("Поднять выше по приоритету")
                                            .clicked()
                                    {
                                        move_req = Some((idx, -1));
                                    }
                                    badge_pill(ui, rule.action.label());
                                });
                            });
                        });
                    ui.add_space(5.0);
                }

                if let Some((idx, delta)) = move_req {
                    let mut moved = false;
                    if let Ok(mut c) = self.ctrl.config.lock() {
                        let target = (idx as isize + delta) as usize;
                        if idx < c.settings.custom_rules.len()
                            && target < c.settings.custom_rules.len()
                        {
                            c.settings.custom_rules.swap(idx, target);
                            c.save();
                            moved = true;
                        }
                    }
                    if moved
                        && matches!(
                            tel.state,
                            ConnectionState::Connected | ConnectionState::Connecting
                        )
                    {
                        self.ctrl.send(ControllerCmd::Reconnect);
                    }
                }

                if let Some(id) = toggle_id {
                    if let Ok(mut c) = self.ctrl.config.lock() {
                        if let Some(r) = c.settings.custom_rules.iter_mut().find(|x| x.id == id) {
                            r.enabled = !r.enabled;
                        }
                        c.save();
                    }
                    if matches!(
                        tel.state,
                        ConnectionState::Connected | ConnectionState::Connecting
                    ) {
                        self.ctrl.send(ControllerCmd::Reconnect);
                    }
                }
                if let Some(id) = delete_id {
                    if let Ok(mut c) = self.ctrl.config.lock() {
                        c.settings.custom_rules.retain(|x| x.id != id);
                        c.save();
                    }
                    if matches!(
                        tel.state,
                        ConnectionState::Connected | ConnectionState::Connecting
                    ) {
                        self.ctrl.send(ControllerCmd::Reconnect);
                    }
                }
            }
        });
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let th = self.theme.tokens;
        let lang = self.current_lang();

        // Language section
        glass_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(lang, "ЯЗЫК ИНТЕРФЕЙСА", "LANGUAGE"))
                        .size(10.5)
                        .color(th.muted)
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if small_pill_btn(ui, Language::En.label(), lang == Language::En).clicked() {
                        if let Ok(mut cfg) = self.ctrl.config.lock() {
                            cfg.settings.language = Language::En;
                            cfg.save();
                        }
                        self.show_toast("Language set to English");
                    }
                    if small_pill_btn(ui, Language::Ru.label(), lang == Language::Ru).clicked() {
                        if let Ok(mut cfg) = self.ctrl.config.lock() {
                            cfg.settings.language = Language::Ru;
                            cfg.save();
                        }
                        self.show_toast("Язык изменён на Русский");
                    }
                });
            });
        });

        ui.add_space(12.0);

        // Windows startup section
        glass_card(ui, |ui| {
            ui.label(
                RichText::new(tr(lang, "АВТОЗАПУСК И WINDOWS", "STARTUP & WINDOWS"))
                    .size(10.5)
                    .color(th.muted)
                    .strong(),
            );
            ui.add_space(10.0);

            let mut auto_on = self.autostart.enabled;
            if ui
                .checkbox(
                    &mut auto_on,
                    RichText::new(tr(
                        lang,
                        "Автозапуск с Windows (свёрнутым в трей)",
                        "Launch with Windows (minimized to tray)",
                    ))
                    .size(13.0)
                    .color(th.text),
                )
                .changed()
            {
                let want_elev = auto_on && self.autostart.elevated && self.elevated;
                match set_autostart(auto_on, want_elev) {
                    Ok(()) => {
                        self.autostart = get_autostart_state();
                        self.show_toast(if auto_on {
                            tr(lang, "Автозапуск включён", "Autostart enabled")
                        } else {
                            tr(lang, "Автозапуск отключён", "Autostart disabled")
                        });
                    }
                    Err(e) => self.show_toast(e),
                }
            }

            ui.add_space(6.0);

            let mut elev_on = self.autostart.enabled && self.autostart.elevated;
            ui.horizontal_wrapped(|ui| {
                let chk = ui.add_enabled(
                    self.elevated,
                    egui::Checkbox::new(
                        &mut elev_on,
                        RichText::new(tr(
                            lang,
                            "Тихий запуск с правами админа (Task Scheduler, без UAC для TUN)",
                            "Silent elevated launch (Task Scheduler, no UAC prompt for TUN)",
                        ))
                        .size(13.0)
                        .color(if self.elevated {
                            th.text
                        } else {
                            th.muted
                        }),
                    ),
                );
                if chk.changed() {
                    match set_autostart(true, elev_on) {
                        Ok(()) => {
                            self.autostart = get_autostart_state();
                            self.show_toast(if elev_on {
                                tr(lang, "Задача в Планировщике создана", "Task Scheduler task created")
                            } else {
                                tr(lang, "Переключено на обычный автозапуск", "Switched to standard autostart")
                            });
                        }
                        Err(e) => self.show_toast(e),
                    }
                }
                if !self.elevated {
                    if small_pill_btn(
                        ui,
                        tr(lang, "Нужны права админа", "Admin required"),
                        false,
                    )
                    .clicked()
                    {
                        self.relaunch_elevated(ctx);
                    }
                }
            });

            ui.add_space(6.0);

            if let Ok(mut cfg) = self.ctrl.config.lock() {
                if ui
                    .checkbox(
                        &mut cfg.settings.auto_connect,
                        RichText::new(tr(
                            lang,
                            "Автоподключение к последнему серверу при запуске",
                            "Auto-connect to last server on launch",
                        ))
                        .size(13.0)
                        .color(th.text),
                    )
                    .changed()
                {
                    cfg.save();
                }
                ui.add_space(6.0);
                if ui
                    .checkbox(
                        &mut cfg.settings.hotkey_enabled,
                        RichText::new(tr(
                            lang,
                            "Глобальный хоткей Ctrl+Alt+V (вкл/выкл VPN)",
                            "Global hotkey Ctrl+Alt+V (toggle VPN)",
                        ))
                        .size(13.0)
                        .color(th.text),
                    )
                    .changed()
                {
                    self.hotkey_enabled_flag
                        .store(cfg.settings.hotkey_enabled, Ordering::Relaxed);
                    notify_hotkey_listener(false);
                    cfg.save();
                }
            }

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                let btn_txt = if self.elevated {
                    tr(
                        lang,
                        "Настроить для повседневного использования",
                        "Configure for daily use",
                    )
                } else {
                    tr(
                        lang,
                        "Запустить от админа для тихого автозапуска",
                        "Relaunch as admin for silent autostart",
                    )
                };
                if small_pill_btn(ui, btn_txt, true).clicked() {
                    if self.elevated {
                        match set_autostart(true, true) {
                            Ok(()) => {
                                self.autostart = get_autostart_state();
                                if let Ok(mut cfg) = self.ctrl.config.lock() {
                                    cfg.settings.mode = VpnMode::Tun;
                                    cfg.settings.auto_connect = true;
                                    cfg.settings.hotkey_enabled = true;
                                    self.hotkey_enabled_flag.store(true, Ordering::Relaxed);
                                    notify_hotkey_listener(false);
                                    cfg.save();
                                }
                                self.show_toast(tr(
                                    lang,
                                    "Готово: тихий автозапуск без UAC + TUN + автоподключение включены",
                                    "Done: silent autostart + TUN + auto-connect enabled",
                                ));
                            }
                            Err(e) => self.show_toast(e),
                        }
                    } else {
                        self.relaunch_elevated(ctx);
                    }
                }
            });
        });

        ui.add_space(12.0);

        // Network & Core section
        glass_card(ui, |ui| {
            ui.label(
                RichText::new(tr(
                    lang,
                    "СЕТЬ И ЯДРО SING-BOX",
                    "NETWORK & SING-BOX CORE",
                ))
                .size(10.5)
                .color(th.muted)
                .strong(),
            );
            ui.add_space(10.0);

            egui::Grid::new("network_settings_grid")
                .num_columns(4)
                .spacing(Vec2::new(10.0, 8.0))
                .show(ui, |ui| {
                    ui.label(RichText::new("Mixed порт:").size(12.5).color(th.muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.mixed_port_buf).desired_width(90.0),
                    );
                    ui.label(
                        RichText::new("Clash API порт:")
                            .size(12.5)
                            .color(th.muted),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.clash_port_buf).desired_width(90.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Remote DNS:").size(12.5).color(th.muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.remote_dns_buf).desired_width(140.0),
                    );
                    ui.label(RichText::new("Direct DNS:").size(12.5).color(th.muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.direct_dns_buf).desired_width(140.0),
                    );
                    ui.end_row();
                });

            ui.add_space(8.0);
            let mut reconnect_for_tun_opt = false;
            if let Ok(mut cfg) = self.ctrl.config.lock() {
                if ui
                    .checkbox(
                        &mut cfg.settings.strict_route,
                        RichText::new(tr(
                            lang,
                            "Строгий TUN-маршрут (защита от утечки DNS Windows SMHNR)",
                            "Strict TUN route (prevent Windows SMHNR DNS leaks)",
                        ))
                        .size(12.5)
                        .color(th.text),
                    )
                    .on_hover_text(tr(
                        lang,
                        "Блокирует утечку UDP/53 на физические адаптеры. Отключите при конфликте с VirtualBox или локальными службами.",
                        "Blocks UDP/53 leaks on physical adapters. Disable if it conflicts with VirtualBox or local services.",
                    ))
                    .changed()
                {
                    cfg.save();
                    reconnect_for_tun_opt = true;
                }
                ui.add_space(4.0);
                if ui
                    .checkbox(
                        &mut cfg.settings.debug_log,
                        RichText::new(tr(
                            lang,
                            "Подробные debug-логи ядра sing-box (для диагностики роутинга)",
                            "Verbose sing-box debug logs (for routing diagnostics)",
                        ))
                        .size(12.5)
                        .color(th.text),
                    )
                    .changed()
                {
                    cfg.save();
                    reconnect_for_tun_opt = true;
                }
            }
            if reconnect_for_tun_opt {
                let is_active = self
                    .ctrl
                    .telemetry
                    .lock()
                    .map(|t| {
                        matches!(
                            t.state,
                            ConnectionState::Connected | ConnectionState::Connecting
                        )
                    })
                    .unwrap_or(false);
                if is_active {
                    self.ctrl.send(ControllerCmd::Reconnect);
                }
            }

            ui.add_space(10.0);

            let busy_dl = self.ctrl.busy_core_download.load(Ordering::Relaxed);
            ui.horizontal_wrapped(|ui| {
                if mono_button(ui, tr(lang, "Сохранить сеть", "Save network")).clicked() {
                    let mixed_port = self
                        .mixed_port_buf
                        .trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|&p| p > 0);
                    let clash_port = self
                        .clash_port_buf
                        .trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|&p| p > 0);
                    let remote_dns = self.remote_dns_buf.trim().to_string();
                    let direct_dns = self.direct_dns_buf.trim().to_string();

                    match (mixed_port, clash_port) {
                        (None, _) => {
                            self.show_toast("Некорректный Mixed порт (укажите 1–65535)");
                        }
                        (_, None) => {
                            self.show_toast("Некорректный Clash API порт (укажите 1–65535)");
                        }
                        (Some(mp), Some(cp)) if mp == cp => {
                            self.show_toast("Mixed порт и Clash API порт должны отличаться");
                        }
                        _ if !is_valid_dns_spec(&remote_dns) || !is_valid_dns_spec(&direct_dns) => {
                            self.show_toast(
                                "Некорректный DNS (пример: 1.1.1.1, 77.88.8.8:53 или https://1.1.1.1/dns-query)",
                            );
                        }
                        (Some(mp), Some(cp)) => {
                            if let Ok(mut cfg) = self.ctrl.config.lock() {
                                cfg.settings.mixed_port = mp;
                                cfg.settings.clash_api_port = cp;
                                cfg.settings.remote_dns = remote_dns.clone();
                                cfg.settings.direct_dns = direct_dns.clone();
                                cfg.save();
                            }
                            self.mixed_port_buf = mp.to_string();
                            self.clash_port_buf = cp.to_string();
                            self.remote_dns_buf = remote_dns;
                            self.direct_dns_buf = direct_dns;
                            let is_active = self
                                .ctrl
                                .telemetry
                                .lock()
                                .map(|t| {
                                    matches!(
                                        t.state,
                                        ConnectionState::Connected | ConnectionState::Connecting
                                    )
                                })
                                .unwrap_or(false);
                            if is_active {
                                self.ctrl.send(ControllerCmd::Reconnect);
                            }
                            self.show_toast("Сетевые настройки сохранены");
                        }
                    }
                }

                let dl_lbl = if busy_dl {
                    tr(lang, "Загрузка ядра...", "Downloading core...")
                } else {
                    tr(lang, "Скачать / обновить sing-box", "Download / update sing-box")
                };
                if mono_button(ui, dl_lbl).clicked() && !busy_dl {
                    self.ctrl.send(ControllerCmd::DownloadCore);
                }

                let busy_chk = self.ctrl.busy_config_check.load(Ordering::Relaxed);
                let chk_lbl = if busy_chk {
                    tr(lang, "Проверка...", "Checking...")
                } else {
                    tr(lang, "Проверить конфиг", "Check config")
                };
                if mono_button(ui, chk_lbl).clicked() && !busy_chk {
                    self.ctrl.send(ControllerCmd::CheckConfig);
                }
            });

            ui.add_space(8.0);
            let core_status = match &self.singbox_version {
                Some(v) => format!(
                    "Статус: Найден ({}) · {}",
                    v,
                    self.singbox_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ),
                None => "Статус: sing-box.exe не найден".to_string(),
            };
            ui.add(
                egui::Label::new(
                    RichText::new(core_status)
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(th.muted),
                )
                .wrap(),
            );
        });

        ui.add_space(12.0);

        // Utilities & HWID
        glass_card(ui, |ui| {
            ui.label(
                RichText::new(tr(
                    lang,
                    "УТИЛИТЫ И УСТРОЙСТВО",
                    "UTILITIES & DEVICE",
                ))
                .size(10.5)
                .color(th.muted)
                .strong(),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if mono_button(ui, tr(lang, "Открыть папку данных", "Open data folder")).clicked() {
                    let dir = AppConfig::data_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    if let Err(e) = new_hidden_command("explorer").arg(dir).spawn() {
                        crate::win_api::append_app_log(&format!(
                            "Failed to open data folder via explorer: {}",
                            e
                        ));
                    }
                }
                if mono_button(
                    ui,
                    tr(lang, "Сбросить системный прокси", "Reset system proxy"),
                )
                .clicked()
                {
                    match set_system_proxy(false, "") {
                        Ok(()) => self.show_toast(tr(
                            lang,
                            "Системный прокси отключён",
                            "System proxy disabled",
                        )),
                        Err(e) => self.show_toast(e),
                    }
                }
                if !self.elevated
                    && mono_button(
                        ui,
                        tr(lang, "Перезапустить от админа", "Relaunch as admin"),
                    )
                    .clicked()
                {
                    self.relaunch_elevated(ctx);
                }
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let hwid_line = format!(
                    "HWID: {} · {} {} ({})",
                    self.device.hwid,
                    self.device.device_os,
                    self.device.os_version,
                    self.device.device_model
                );
                let text_w = (ui.available_width() - 95.0).max(140.0);
                truncated_label_capped(
                    ui,
                    &hwid_line,
                    RichText::new(&hwid_line)
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(th.muted),
                    FontId::new(11.0, FontFamily::Monospace),
                    text_w,
                    None,
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if small_pill_btn(ui, "Копировать", false).clicked() {
                        ctx.copy_text(self.device.hwid.clone());
                        self.show_toast("HWID скопирован");
                    }
                });
            });
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "Хоткеи: 1–5 вкладки · Esc свернуть в трей · Конфиг: {}",
                        AppConfig::config_file().display()
                    ))
                    .font(FontId::new(11.0, FontFamily::Monospace))
                    .color(th.muted),
                )
                .wrap(),
            );
        });

        ui.add_space(12.0);

        // Updates
        glass_card(ui, |ui| {
            ui.label(
                RichText::new(tr(lang, "ОБНОВЛЕНИЯ", "UPDATES"))
                    .size(10.5)
                    .color(th.muted)
                    .strong(),
            );
            ui.add_space(10.0);

            let mut check_updates = self
                .ctrl
                .config
                .lock()
                .map(|c| c.check_updates)
                .unwrap_or(true);

            if ui
                .checkbox(
                    &mut check_updates,
                    tr(
                        lang,
                        "Проверять обновления на GitHub в фоне",
                        "Check for updates on GitHub in background",
                    ),
                )
                .changed()
            {
                if let Ok(mut c) = self.ctrl.config.lock() {
                    c.check_updates = check_updates;
                    c.save();
                }
            }

            ui.add_space(8.0);
            update_settings_row(ui, &self.updater, true);
        });
    }
}

fn header_icon_btn(ui: &mut egui::Ui, label: &str, tooltip: &str) -> egui::Response {
    let th = active_tokens(ui.ctx());
    let btn = egui::Button::new(
        RichText::new(label)
            .font(FontId::new(13.0, FontFamily::Monospace))
            .color(th.muted),
    )
    .fill(Color32::TRANSPARENT)
    .stroke(Stroke::NONE)
    .rounding(Rounding::same(6.0))
    .min_size(Vec2::new(26.0, 26.0));
    ui.add(btn).on_hover_text(tooltip)
}

fn small_pill_btn(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let th = active_tokens(ui.ctx());
    let fill = if active { th.accent } else { th.elevated };
    let text_col = if active { th.accent_fg } else { th.muted };
    let btn = egui::Button::new(RichText::new(label).size(11.5).color(text_col))
        .fill(fill)
        .stroke(if active {
            Stroke::NONE
        } else {
            Stroke::new(1.0_f32, th.border)
        })
        .rounding(Rounding::same(6.0))
        .min_size(Vec2::new(0.0, 24.0));
    ui.add(btn)
}

fn mono_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let th = active_tokens(ui.ctx());
    let btn = egui::Button::new(RichText::new(label).size(12.0).color(th.text))
        .fill(th.elevated)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(th.radius_control))
        .min_size(Vec2::new(0.0, 30.0));
    ui.add(btn)
}

fn badge_pill(ui: &mut egui::Ui, text: &str) {
    let th = active_tokens(ui.ctx());
    Frame::none()
        .fill(th.elevated)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(5.0, 2.0))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::new(10.0, FontFamily::Monospace))
                    .color(th.muted),
            );
        });
}

fn badge_pill_truncated(
    ui: &mut egui::Ui,
    text: &str,
    max_w: f32,
    hover_text: Option<&str>,
) {
    let th = active_tokens(ui.ctx());
    let font_id = FontId::new(10.0, FontFamily::Monospace);
    let inner_cap = (max_w - 12.0).max(48.0);
    let measured = ui
        .fonts(|f| f.layout_no_wrap(text.to_string(), font_id.clone(), th.muted).size().x)
        + 4.0;
    let label_w = measured.min(inner_cap);
    let truncated = measured > inner_cap;

    let resp = Frame::none()
        .fill(th.elevated)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(5.0, 2.0))
        .show(ui, |ui| {
            ui.set_max_width(label_w);
            ui.add(
                egui::Label::new(RichText::new(text).font(font_id).color(th.muted))
                    .truncate(),
            )
        })
        .inner;

    if let Some(detail) = hover_text {
        resp.on_hover_text(detail);
    } else if truncated {
        resp.on_hover_text(text);
    }
}

fn truncated_label_capped(
    ui: &mut egui::Ui,
    text: &str,
    rich: RichText,
    font_id: FontId,
    max_w: f32,
    hover_text: Option<&str>,
) {
    let th = active_tokens(ui.ctx());
    let cap = max_w.max(32.0);
    let measured = ui
        .fonts(|f| f.layout_no_wrap(text.to_string(), font_id.clone(), th.text).size().x)
        + 6.0;
    let w = measured.min(cap);
    let h = (font_id.size + 5.0).max(18.0);
    let resp = ui
        .allocate_ui_with_layout(Vec2::new(w, h), Layout::left_to_right(Align::Center), |ui| {
            ui.set_max_width(w);
            ui.add(egui::Label::new(rich).truncate())
        })
        .inner;
    if let Some(ht) = hover_text {
        resp.on_hover_text(ht);
    } else if measured > cap {
        resp.on_hover_text(text);
    }
}

fn glass_card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    let th = active_tokens(ui.ctx());
    let outer_w = ui.available_width();
    let inner_w = (outer_w - 34.0).max(100.0);
    Frame::none()
        .fill(th.surface)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(th.radius_card))
        .inner_margin(Margin::symmetric(16.0, 14.0))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.vertical(|ui| {
                add_contents(ui);
            });
        });
}

fn kpi_card(ui: &mut egui::Ui, width: f32, title: &str, value: &str, sub: &str) {
    let th = active_tokens(ui.ctx());
    let inner_w = (width - 30.0).max(80.0);
    Frame::none()
        .fill(th.surface)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(th.radius_card))
        .inner_margin(Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.vertical(|ui| {
                ui.add(
                    egui::Label::new(RichText::new(title).size(10.0).color(th.muted).strong())
                        .truncate(),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(value)
                            .font(FontId::new(18.0, FontFamily::Monospace))
                            .color(th.text)
                            .strong(),
                    )
                    .truncate(),
                );
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(RichText::new(sub).size(11.0).color(th.muted))
                        .truncate(),
                );
            });
        });
}

fn progress_bar(ui: &mut egui::Ui, frac: f32, height: f32, fill: Color32) {
    let th = active_tokens(ui.ctx());
    let avail = ui.available_width();
    let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(avail, height), Sense::hover());
    ui.painter()
        .rect_filled(bar_rect, Rounding::same(height * 0.5), th.elevated);
    let fill_rect = Rect::from_min_size(
        bar_rect.min,
        Vec2::new((avail * frac.clamp(0.0, 1.0)).max(2.0), height),
    );
    ui.painter()
        .rect_filled(fill_rect, Rounding::same(height * 0.5), fill);
}

fn render_speed_chart(
    ui: &mut egui::Ui,
    history: &std::collections::VecDeque<(u64, u64)>,
    height: f32,
) {
    let th = active_tokens(ui.ctx());
    let avail_w = ui.available_width();
    let n = history.len().max(1);
    let max_val = history
        .iter()
        .map(|&(d, u)| d.max(u))
        .max()
        .unwrap_or(0)
        .max(1024);

    let (rect, _) = ui.allocate_exact_size(Vec2::new(avail_w, height + 16.0), Sense::hover());
    let gap = 2.0;
    let bar_w = ((avail_w - gap * (n.saturating_sub(1) as f32)) / n as f32).max(3.0);

    for (i, &(down, up)) in history.iter().enumerate() {
        let x = rect.left() + i as f32 * (bar_w + gap);
        let col_rect = Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(bar_w, height));
        let resp = ui.interact(
            col_rect,
            egui::Id::new(("spd_bar", i)),
            Sense::hover(),
        );

        ui.painter()
            .rect_filled(col_rect, Rounding::same(2.0), th.elevated);

        if down > 0 {
            let frac = (down as f32 / max_val as f32).clamp(0.02, 1.0);
            let fill_h = (frac * height).max(3.0);
            let r = Rect::from_min_max(
                egui::pos2(x, rect.top() + height - fill_h),
                egui::pos2(x + bar_w, rect.top() + height),
            );
            let col = if resp.hovered() { th.text } else { th.accent };
            ui.painter().rect_filled(r, Rounding::same(2.0), col);
        }

        if up > 0 {
            let frac = (up as f32 / max_val as f32).clamp(0.02, 1.0);
            let fill_h = (frac * height).max(2.0);
            let r = Rect::from_min_max(
                egui::pos2(x, rect.top() + height - fill_h),
                egui::pos2(x + bar_w * 0.45, rect.top() + height),
            );
            ui.painter()
                .rect_filled(r, Rounding::same(1.5), th.muted);
        }

        let secs_ago = n.saturating_sub(1 + i);
        resp.on_hover_text(format!(
            "-{}с\n↓ {}\n↑ {}",
            secs_ago,
            format_speed(down),
            format_speed(up)
        ));
    }

    for (idx, lbl) in [(0, "-60с"), (n / 2, "-30с"), (n - 1, "сейчас")] {
        let x = rect.left() + idx as f32 * (bar_w + gap) + bar_w * 0.5;
        let align = if idx == 0 {
            egui::Align2::LEFT_CENTER
        } else if idx + 1 >= n {
            egui::Align2::RIGHT_CENTER
        } else {
            egui::Align2::CENTER_CENTER
        };
        ui.painter().text(
            egui::pos2(x, rect.top() + height + 9.0),
            align,
            lbl,
            FontId::new(10.0, FontFamily::Monospace),
            th.muted,
        );
    }
}

fn render_split_bar(ui: &mut egui::Ui, proxy_bytes: u64, direct_bytes: u64) {
    let th = active_tokens(ui.ctx());
    let avail_w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(avail_w, 10.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, Rounding::same(5.0), th.elevated);

    let sum = proxy_bytes.saturating_add(direct_bytes);
    if sum == 0 {
        return;
    }

    let p_w = (proxy_bytes as f32 / sum as f32) * avail_w;
    if p_w >= 2.0 {
        let seg = Rect::from_min_size(rect.min, Vec2::new((p_w - 1.5).max(2.0), 10.0));
        ui.painter().rect_filled(
            seg,
            Rounding {
                nw: 5.0,
                sw: 5.0,
                ne: if direct_bytes == 0 { 5.0 } else { 2.0 },
                se: if direct_bytes == 0 { 5.0 } else { 2.0 },
            },
            th.text,
        );
    }
    let d_w = avail_w - p_w;
    if d_w >= 2.0 {
        let seg = Rect::from_min_size(
            egui::pos2(rect.left() + p_w + 1.0, rect.top()),
            Vec2::new((d_w - 1.0).max(2.0), 10.0),
        );
        ui.painter().rect_filled(
            seg,
            Rounding {
                nw: if proxy_bytes == 0 { 5.0 } else { 2.0 },
                sw: if proxy_bytes == 0 { 5.0 } else { 2.0 },
                ne: 5.0,
                se: 5.0,
            },
            th.muted,
        );
    }
}
