use eframe::egui;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::model::{RoutingPreset, VpnMode};
use crate::win_api::{
    get_foreground_hwnd, get_system_dpi, hide_hwnd, is_window_visible, wake_hidden_hwnd,
};

pub enum TrayAction {
    ShowWindow,
    ToggleConnect,
    Reconnect,
    ToggleMode,
    CycleRouting,
    OpenDataFolder,
    Quit,
}

pub struct AppTray {
    tray: TrayIcon,
    rx: Receiver<TrayAction>,
    item_mode: MenuItem,
    item_routing: MenuItem,
    item_connect: MenuItem,
    icon_disconnected: Icon,
    icon_connected: Icon,
    last_connected: bool,
    last_active: bool,
    last_mode: VpnMode,
    last_routing: RoutingPreset,
    last_tooltip: String,
}

impl AppTray {
    pub fn new(
        ctx: egui::Context,
        visible_flag: Arc<AtomicBool>,
        hwnd: isize,
        initial_mode: VpnMode,
        initial_routing: RoutingPreset,
    ) -> Result<Self, String> {
        let menu = Menu::new();
        let item_open = MenuItem::new("Открыть mono.vpn", true, None);
        let item_connect = MenuItem::new("Подключить", true, None);
        let item_reconnect = MenuItem::new("Переподключить", true, None);
        let item_mode = MenuItem::new(format!("Режим: {}", initial_mode.label()), true, None);
        let item_routing = MenuItem::new(
            format!("Роутинг: {}", initial_routing.label()),
            true,
            None,
        );
        let item_folder = MenuItem::new("Папка данных", true, None);
        let item_quit = MenuItem::new("Выход", true, None);

        let id_open = item_open.id().clone();
        let id_connect = item_connect.id().clone();
        let id_reconnect = item_reconnect.id().clone();
        let id_mode = item_mode.id().clone();
        let id_routing = item_routing.id().clone();
        let id_folder = item_folder.id().clone();
        let id_quit = item_quit.id().clone();

        let _ = menu.append(&item_open);
        let _ = menu.append(&item_connect);
        let _ = menu.append(&item_reconnect);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_mode);
        let _ = menu.append(&item_routing);
        let _ = menu.append(&item_folder);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_quit);

        let (rgba_off, rgba_on, dim) = if get_system_dpi() <= 96 {
            (
                include_bytes!("../assets/icon_16.rgba").to_vec(),
                include_bytes!("../assets/icon_connected_16.rgba").to_vec(),
                16u32,
            )
        } else {
            (
                include_bytes!("../assets/icon_32.rgba").to_vec(),
                include_bytes!("../assets/icon_connected_32.rgba").to_vec(),
                32u32,
            )
        };
        let icon_disconnected = Icon::from_rgba(rgba_off, dim, dim).map_err(|e| e.to_string())?;
        let icon_connected = Icon::from_rgba(rgba_on, dim, dim).map_err(|e| e.to_string())?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("mono.vpn · Отключено")
            .with_icon(icon_disconnected.clone())
            .build()
            .map_err(|e| e.to_string())?;

        let (tx, rx) = mpsc::channel::<TrayAction>();

        let ctx_icon = ctx.clone();
        let vis_icon = visible_flag.clone();
        let tx_icon = tx.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let fg = get_foreground_hwnd();
                let open_and_focused = is_window_visible(hwnd) && fg == hwnd;
                if open_and_focused {
                    vis_icon.store(false, Ordering::Relaxed);
                    hide_hwnd(hwnd);
                } else {
                    let _ = tx_icon.send(TrayAction::ShowWindow);
                    vis_icon.store(true, Ordering::Relaxed);
                    wake_hidden_hwnd(hwnd);
                    ctx_icon.request_repaint();
                }
            }
        }));

        let ctx_menu = ctx.clone();
        let vis_menu = visible_flag;
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if event.id == id_open {
                let _ = tx.send(TrayAction::ShowWindow);
                vis_menu.store(true, Ordering::Relaxed);
                wake_hidden_hwnd(hwnd);
                ctx_menu.request_repaint();
            } else if event.id == id_connect {
                let _ = tx.send(TrayAction::ToggleConnect);
                if vis_menu.load(Ordering::Relaxed) {
                    ctx_menu.request_repaint();
                } else {
                    wake_hidden_hwnd(hwnd);
                }
            } else if event.id == id_reconnect {
                let _ = tx.send(TrayAction::Reconnect);
                if vis_menu.load(Ordering::Relaxed) {
                    ctx_menu.request_repaint();
                } else {
                    wake_hidden_hwnd(hwnd);
                }
            } else if event.id == id_mode {
                let _ = tx.send(TrayAction::ToggleMode);
                if vis_menu.load(Ordering::Relaxed) {
                    ctx_menu.request_repaint();
                } else {
                    wake_hidden_hwnd(hwnd);
                }
            } else if event.id == id_routing {
                let _ = tx.send(TrayAction::CycleRouting);
                if vis_menu.load(Ordering::Relaxed) {
                    ctx_menu.request_repaint();
                } else {
                    wake_hidden_hwnd(hwnd);
                }
            } else if event.id == id_folder {
                let _ = tx.send(TrayAction::OpenDataFolder);
                if vis_menu.load(Ordering::Relaxed) {
                    ctx_menu.request_repaint();
                } else {
                    wake_hidden_hwnd(hwnd);
                }
            } else if event.id == id_quit {
                let _ = tx.send(TrayAction::Quit);
                if vis_menu.load(Ordering::Relaxed) {
                    ctx_menu.request_repaint();
                } else {
                    wake_hidden_hwnd(hwnd);
                }
            }
        }));

        Ok(Self {
            tray,
            rx,
            item_mode,
            item_routing,
            item_connect,
            icon_disconnected,
            icon_connected,
            last_connected: false,
            last_active: false,
            last_mode: initial_mode,
            last_routing: initial_routing,
            last_tooltip: "mono.vpn · Отключено".to_string(),
        })
    }

    pub fn update_status(
        &mut self,
        connected: bool,
        active: bool,
        mode: VpnMode,
        routing: RoutingPreset,
        tooltip: &str,
    ) {
        if connected != self.last_connected {
            self.last_connected = connected;
            let icon = if connected {
                self.icon_connected.clone()
            } else {
                self.icon_disconnected.clone()
            };
            let _ = self.tray.set_icon(Some(icon));
        }
        if active != self.last_active {
            self.last_active = active;
            self.item_connect
                .set_text(if active { "Отключить" } else { "Подключить" });
        }
        if mode != self.last_mode {
            self.last_mode = mode;
            self.item_mode.set_text(format!("Режим: {}", mode.label()));
        }
        if routing != self.last_routing {
            self.last_routing = routing;
            self.item_routing
                .set_text(format!("Роутинг: {}", routing.label()));
        }
        if tooltip != self.last_tooltip {
            self.last_tooltip.clear();
            self.last_tooltip.push_str(tooltip);
            let _ = self.tray.set_tooltip(Some(tooltip));
        }
    }

    pub fn poll_actions(&self) -> Vec<TrayAction> {
        let mut actions = Vec::new();
        while let Ok(a) = self.rx.try_recv() {
            actions.push(a);
        }
        actions
    }
}
