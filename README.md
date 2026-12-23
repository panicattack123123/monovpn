# monovpn

Minimalist monochrome Windows 11 VPN client powered by `sing-box` — TUN & System Proxy modes, smart Russian & LAN bypass routing, live traffic analytics, HWID subscriptions, and built-in 1-click SHA-256 auto-updates.

[![Download](https://img.shields.io/badge/Download-Latest_.exe-FAFAFA?style=flat-square&labelColor=09090B)](https://github.com/panicattack123123/monovpn/releases/latest)
[![monohub](https://img.shields.io/badge/Install_via-monohub-18181B?style=flat-square&labelColor=09090B)](https://github.com/panicattack123123/monohub/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows_11-18181B?style=flat-square&labelColor=09090B)](https://panicattack123123.github.io/mono/)
[![License](https://img.shields.io/badge/License-MIT-18181B?style=flat-square&labelColor=09090B)](LICENSE)

![monovpn preview](https://panicattack123123.github.io/mono/assets/monovpn.png)

## Features

- **Multi-Protocol Support (`sing-box`)**: Imports `vless://` (Reality, TLS, WS, gRPC, HTTPUpgrade), `vmess://`, `trojan://`, `ss://` (Shadowsocks), `hysteria2://` / `hy2://`, `tuic://`, Base64/plain subscriptions, and raw `sing-box` JSON configs.
- **TUN & System Proxy Modes**: Switch seamlessly between full-system `TUN` mode (all apps & games) and `System Proxy` mode (no administrator privileges required).
- **Smart Russian & LAN Bypass Routing**: Built-in presets (`Весь трафик в VPN`, `РФ и локалка напрямую`, `Только свои правила`) plus one-click `→ Direct`, `→ Proxy`, and `× Block` rules directly from the live Traffic view.
- **Live Traffic Monitor**: Real-time 60-second speed chart, Proxy vs Direct split bar, per-app and per-domain traffic breakdown, active connections inspector, and `sing-box` logs.
- **Automatic `sing-box` Download**: Automatically locates `sing-box.exe` next to the binary or downloads/updates the latest release right from the **Настройки** tab.
- **HWID & Subscription Quota**: Optional `x-hwid` / `x-device-os` / `x-ver-os` / `x-device-model` headers derived from Windows `MachineGuid`, plus live traffic quota & expiry display from `Subscription-Userinfo`.
- **In-App 1-Click Auto-Updater**: Checks GitHub Releases silently, downloads in background with progress, verifies SHA-256, and self-replaces on restart.
- **Instant Windows Startup & Tray**: Starts minimized (`--minimized`), auto-hides tray icon when managed by `monohub`, supports silent elevated startup via Windows Task Scheduler (no UAC prompt for TUN), and global `Ctrl+Alt+V` toggle hotkey.

## Download

Grab the portable single-file `.exe` from [Releases](https://github.com/panicattack123123/monovpn/releases/latest) or install the whole suite in 1 click via **[monohub](https://github.com/panicattack123123/monohub/releases/latest)**.

## Build from Source

Requires Rust (`x86_64-pc-windows-gnu` recommended so `windres` embeds the Windows icon resource via `build.rs`). Place `sing-box.exe` next to `monovpn.exe` or download it from the in-app **Настройки** tab.

```powershell
cargo build --release
```

The compiled binary will be at `target/release/monovpn.exe`.

## Data Storage & Privacy

100% local with zero telemetry. Configuration, subscriptions, and runtime `sing-box` config are stored under:

- `%LOCALAPPDATA%\monovpn\config.json`

## mono suite

Part of a minimalist monochrome Windows 11 utility suite built on **[mono-core](https://github.com/panicattack123123/mono-core)** · **[Website](https://panicattack123123.github.io/mono/)**:

- **[monohub](https://github.com/panicattack123123/monohub)** — Unified launcher, updater & tray consolidator
- **[monobar](https://github.com/panicattack123123/monobar)** — Quick-bar for clipboard history, inline calculator, notes, and timers
- **[monomix](https://github.com/panicattack123123/monomix)** — Per-app audio mixer, `Alt+Wheel` volume control, native OSD, and voice ducking
- **[monotrack](https://github.com/panicattack123123/monotrack)** — Screen-time & activity tracker with smart media AFK bypass
- **[monoled](https://github.com/panicattack123123/monoled)** — Bluetooth LE LED strip controller with Ambilight & WASAPI Music Sync
- **[monovpn](https://github.com/panicattack123123/monovpn)** — Monochrome `sing-box` VPN client with TUN, live traffic breakdown, and split routing
- **[monocap](https://github.com/panicattack123123/monocap)** — Zero-SSD-wear RAM instant replay buffer & annotated screenshots
- **[monopress](https://github.com/panicattack123123/monopress)** — Native GPU/CPU video compressor for Discord & Telegram size limits

## License

[MIT](LICENSE)

<sub>Made with love & Antigravity.</sub>
