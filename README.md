# monovpn

Minimalist monochrome Windows VPN client powered by `sing-box` — TUN + System Proxy modes, smart Russian & LAN bypass routing, live traffic analytics, HWID subscriptions, and silent elevated Windows autostart.

## Features

- **Multi-Protocol Support (`sing-box`)**: Imports `vless://` (Reality, TLS, WS, gRPC, HTTPUpgrade), `vmess://`, `trojan://`, `ss://` (Shadowsocks), `hysteria2://` / `hy2://`, `tuic://`, Base64/plain subscriptions, and raw `sing-box` JSON configs.
- **TUN & System Proxy Modes**: Switch seamlessly between full-system `TUN` mode (all apps & games) and `System Proxy` mode (no administrator privileges required).
- **Smart Russian & LAN Bypass Routing**: Built-in presets (`Весь трафик в VPN`, `РФ и локалка напрямую`, `Только свои правила`) plus one-click `→ Direct`, `→ Proxy`, and `× Block` rules directly from the live Traffic view.
- **Live Traffic Monitor**: Real-time 60-second speed chart, Proxy vs Direct split bar, per-app and per-domain traffic breakdown, active connections inspector, and `sing-box` logs.
- **Automatic `sing-box` Download**: Automatically locates `sing-box.exe` next to the binary or downloads/updates the latest release right from the **Настройки** tab.
- **HWID & Subscription Quota**: Optional `x-hwid` / `x-device-os` / `x-ver-os` / `x-device-model` headers derived from Windows `MachineGuid`, plus live traffic quota & expiry display from `Subscription-Userinfo`.
- **Instant Windows Startup & Tray**: Starts minimized to the system tray (`--minimized`), auto-connects to the selected server, supports silent elevated startup via Windows Task Scheduler (no UAC prompt for TUN), global `Ctrl+Alt+V` toggle hotkey, and quiet background GitHub release update checks.

## Build from Source

Requires Rust (`x86_64-pc-windows-gnu` recommended so `windres` embeds the Windows icon resource via `build.rs`). Place `sing-box.exe` next to `monovpn.exe` or download it from the in-app **Настройки** tab.

```powershell
cargo build --release
```

The compiled binary will be at `target/release/monovpn.exe`.

## Data Storage & Privacy

100% local with zero telemetry. Configuration, subscriptions, and runtime `sing-box` config are stored under:

- `%LOCALAPPDATA%\monovpn\config.json`

Optional background update checks query the public GitHub Releases API (`panicattack123123/monovpn`) and can be disabled in **Настройки**.

## mono suite

Part of a minimalist monochrome Windows utility suite built on **[mono-core](https://github.com/panicattack123123/mono-core)**:

- **[monobar](https://github.com/panicattack123123/monobar)** — Quick-bar for clipboard history, inline calculator, notes, and timers
- **[monoled](https://github.com/panicattack123123/monoled)** — Minimalist RGB & LED desk/strip controller
- **[monomix](https://github.com/panicattack123123/monomix)** — Per-app audio mixer, `Alt+Wheel` volume control, native OSD, and voice ducking
- **[monotrack](https://github.com/panicattack123123/monotrack)** — Screen-time & activity tracker with smart media AFK bypass
- **[monovpn](https://github.com/panicattack123123/monovpn)** — Monochrome `sing-box` VPN client with TUN, live traffic breakdown, and split routing

## License

[MIT](LICENSE)

<sub>Made with love & Antigravity.</sub>
