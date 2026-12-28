#![windows_subsystem = "windows"]

mod model;
mod parser;
mod singbox;
mod tray;
mod ui;
mod win_api;

use eframe::egui;
use model::{AppConfig, VpnMode};
use singbox::{ControllerCmd, VpnController};
use std::sync::Arc;
use ui::MonovpnApp;
use win_api::{
    append_app_log, clear_stale_local_system_proxy, emergency_reset_system_proxy, is_elevated,
    kill_stale_singbox, relaunch_as_admin, SingleInstanceGuard,
};

fn main() -> eframe::Result<()> {
    // Ephemeral isolated helper mode for sending CTRL_C_EVENT to sing-box.exe without ever
    // calling AttachConsole/FreeConsole in the main GUI process (prevents ERROR_INVALID_HANDLE).
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 3 && raw_args[1] == "--send-ctrl-c" {
        let code = raw_args[2]
            .parse::<u32>()
            .map(win_api::run_send_ctrl_c_helper)
            .unwrap_or(2);
        std::process::exit(code);
    }

    mono_core::updater::cleanup_old_update_files();
    mono_core::win::enable_per_monitor_dpi();
    mono_core::win::allow_taskbar_created_message();

    std::panic::set_hook(Box::new(|info| {
        emergency_reset_system_proxy();
        append_app_log(&format!("PANIC: {}", info));
    }));

    let args = raw_args;
    let start_minimized = args.iter().any(|a| a == "--minimized");
    let no_elevate = args.iter().any(|a| a == "--no-elevate");
    let elevated = is_elevated();

    append_app_log(&format!(
        "Startup: minimized={} elevated={} args={:?}",
        start_minimized, elevated, args
    ));

    let mut guard = match SingleInstanceGuard::acquire() {
        Some(g) => g,
        None => {
            append_app_log("Another instance is active; signaled and exiting.");
            return Ok(());
        }
    };

    win_api::reconcile_autostart_no_duplicates();

    let cfg = AppConfig::load();

    // Auto-elevate manual GUI launches when TUN mode is configured
    if !start_minimized && !elevated && !no_elevate && cfg.settings.mode == VpnMode::Tun {
        drop(guard);
        if relaunch_as_admin().is_ok() {
            append_app_log("Relaunching as admin for TUN mode.");
            return Ok(());
        }
        append_app_log("Admin elevation declined; continuing non-elevated.");
        guard = match SingleInstanceGuard::acquire() {
            Some(g) => g,
            None => return Ok(()),
        };
    }

    // Ensure no orphaned sing-box.exe from a previous crash survives, then clear any stale
    // local system proxy pointing at our own mixed_port (regardless of configured VpnMode).
    let runtime_path = AppConfig::runtime_config_file();
    kill_stale_singbox(singbox::find_singbox_exe().as_deref(), &runtime_path);
    clear_stale_local_system_proxy(cfg.settings.mixed_port);

    let should_auto_connect = cfg.settings.auto_connect && cfg.selected_server().is_some();
    let should_auto_ping = !cfg.servers.is_empty() && cfg.servers.iter().all(|s| s.ping_ms.is_none());
    let controller = VpnController::new(cfg);

    if should_auto_ping {
        controller.send(ControllerCmd::TestPingAll);
    }

    let app_icon = Arc::new(egui::IconData {
        rgba: include_bytes!("../assets/icon_64.rgba").to_vec(),
        width: 64,
        height: 64,
    });

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("mono.vpn")
            .with_icon(app_icon)
            .with_inner_size([920.0, 660.0])
            .with_min_inner_size([720.0, 520.0])
            .with_decorations(false)
            .with_transparent(false)
            .with_active(!start_minimized)
            .with_visible(false),
        ..Default::default()
    };

    let ctrl_exit = controller.clone();
    let res = eframe::run_native(
        "mono.vpn",
        options,
        Box::new(move |cc| {
            Ok(Box::new(MonovpnApp::new(
                cc,
                controller,
                guard,
                start_minimized,
                should_auto_connect,
            )))
        }),
    );
    if let Err(ref e) = res {
        append_app_log(&format!("eframe exited with error: {}", e));
    }
    ctrl_exit.shutdown();
    append_app_log("Clean shutdown complete.");
    res
}
