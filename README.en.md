<p align="center">
  <img src="assets/logo.png" alt="ddpi logo" width="128" />
</p>

<h1 align="center">ddpi</h1>

<p align="center">
  <a href="README.md">Türkçe</a> | <strong>English</strong>
</p>

<p align="center">
  Lightweight local <strong>DoH + TLS Record-Splitting</strong> proxy for Discord and web traffic on DPI-restricted networks.
</p>

---

## Features (v1.7.0)

- **DNS-over-HTTPS (DoH)**: Encrypted DNS resolution with TTL-aware LRU caching to bypass DNS poisoning and blocks.
- **TLS Record & SNI Splitting**: Supports `record-32`, `record-16`, `sni-split`, `sni-small`, `random-split`, `tls-tcp-combo`, and `tcp-frag`.
- **Auto Scan (`--auto`)**: Probes strategies in parallel to pick the fastest reliable bypass mode, cleanly cancelling pending probes on timeout.
- **Domain Learning**: Learns per-domain strategies, persists them in network-isolated profiles, and applies them to subsequent connections.
- **Network Change Detection**: Invalidates stale profiles on Wi-Fi/Ethernet/VPN switches, loads the new network's profile, and triggers re-scan when needed.
- **HTTP `CONNECT` + SOCKS5 (TCP & UDP ASSOCIATE)**: Listens on `127.0.0.1:8888` (HTTP) and `127.0.0.1:8889` (SOCKS5) by default.
- **System Tray Menu**: One-click Discord or isolated browser launch, mode switching, network re-scan, log viewer, and update check.
- **Fast Startup**: Proxy listener binds immediately while Discord/browser launch and DoH pre-warming run in the background.

---

## Installation & Usage

### Prebuilt Binaries (Windows & Linux)

Download the binary for your OS from [Releases](https://github.com/dante1465/ddpi/releases):

- **Windows (x64)**: `ddpi-windows-x64.exe`
- **Linux (x64)**: `ddpi-linux-x64`

Run by double-clicking or from the terminal:

```bash
ddpi.exe
```

### Command-Line Options

| Option | Description |
|---|---|
| `--port <PORT>` | HTTP proxy port (default: `8888`) |
| `--socks-port <PORT>` | SOCKS5 proxy port (default: `8889`) |
| `--host <HOST>` | Bind address (default: `127.0.0.1`) |
| `--mode <MODE>` | Bypass mode (`record-32`, `sni-split`, `sni-small`, `random-split`, `tls-tcp-combo`, `none`) |
| `--auto` | Run automatic network scan on startup |
| `--no-launch` | Do not auto-launch Discord |
| `--browser` | Launch an isolated browser session instead of Discord |
| `--no-tray` | Disable the system tray icon |
| `--report` | Write a `ddpi-report.txt` diagnostic report |
| `--version` | Print version information |

---

## Building & Testing from Source

Requirement: **Rust 1.82+** (MSRV `1.82`).

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

For Linux system tray support:

```bash
sudo apt-get install -y libgtk-3-dev libayatana-appindicator3-dev libxdo-dev
```

---

## License

[GPL-3.0-only](LICENSE)
