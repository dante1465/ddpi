# ddpi

[English](README.md) | [Türkçe](README.tr.md)

[![Release](https://img.shields.io/github/v/release/dante1465/ddpi?style=flat-square)](../../releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)](#usage)

A minimal local HTTP CONNECT proxy written in Rust that lets the desktop Discord client connect on networks with SNI-based DPI filtering.

**Direct Downloads (Latest):** [Windows x64 (.exe)](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-windows-x64.exe) | [Linux x64](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-linux-x64) | [macOS arm64](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-macos-arm64) | [macOS x64](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-macos-x64)

## What it is (and is not)

- **Local proxy only:** Does not encrypt traffic, does not hide your IP, and is not a VPN.
- **No admin/root required:** Runs in user space without kernel drivers or system-wide proxy changes.
- **Zero impact on other apps:** Only Discord (`Discord`, `DiscordPTB`, or `DiscordCanary`) is launched with `--proxy-server` (TCP/UI/text). Games and browsers use your direct connection. Note: `ddpi` proxies TCP traffic only (no UDP/WebRTC voice relay).

| | ddpi | VPN | Kernel DPI tools |
|---|---|---|---|
| Admin / root required | No | Usually | Yes |
| System-wide routing | No | Yes (unless split) | Yes |
| Affects game ping | No | Usually | Possible |
| Cross-platform | Windows, Linux, macOS | Yes | Mostly Windows/Linux |

## How it works

1. Resolves Discord hostnames over HTTPS (Cloudflare `1.1.1.1` DoH, falling back to Google `8.8.8.8` DoH and system DNS) with an in-memory LRU cache and multi-IP failover.
2. Splits outbound TLS `ClientHello` handshake records into 32-byte TLS records in a single write (configurable via `--chunk-size`).
3. Launches Discord with `--proxy-server=http://127.0.0.1:8888 --disable-quic` and sets `DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS: 1` in `settings.json` so the updater does not stall.
4. Exits automatically after 5 minutes with zero active connections.

## Usage

Download the binary for your OS from [Releases](../../releases):

- **Windows:** Double-click `ddpi-windows-x64.exe` (runs without a console window and creates a `ddpi` desktop shortcut on first run).
- **Linux / macOS:**
  ```sh
  chmod +x ddpi-*
  ./ddpi-*
  ```

## Tutorial (First-Time Setup)

1. **If Discord is already installed:** Download `ddpi` for your OS and run it. On first launch it scans your network, caches the fastest mode, creates a desktop shortcut, and opens Discord.
2. **If Discord is not installed yet:** Run `ddpi --browser` to open an isolated browser window, download Discord from `discord.com/download`, install it, and then run `ddpi`.

### System Tray Menu

Right-click the `ddpi` icon in the system tray to access:
- **ddpi v1.4.1 — Active (:8888):** Shows the active version and local HTTP port.
- **Launch Discord:** Opens Discord routed through `ddpi`.
- **Launch Browser:** Opens Chrome/Edge/Brave in an isolated session via `ddpi`.
- **Split Mode:** Switch TLS/TCP splitting strategy (`record-32`, `sni-split`, `sni-small`, `random-split`, `tls-tcp-combo`).
- **Re-scan Network (--auto):** Re-tests strategies on your current network.
- **Open Log File:** Opens `ddpi.log` for troubleshooting.
- **Restore Discord Settings:** Restores `settings.json` to its original state.
- **Check for Updates:** Checks GitHub Releases and verifies SHA-256 before updating.
- **Exit:** Restores settings and stops `ddpi` cleanly.

### CLI flags

```sh
ddpi --auto               # Probe strategies on discord.com and cache the fastest one
ddpi --mode sni-split     # Strategy: record-32 | record-16 | sni-split | tcp-frag-2 | combo
ddpi --browser            # Launch Chrome/Edge/Brave in an isolated session via ddpi
ddpi --no-launch          # Start HTTP (:8888) + SOCKS5 TCP (:1080) without launching Discord
ddpi --no-tray            # Disable the system tray icon
ddpi --host 127.0.0.1     # Bind address (non-loopback requires --proxy-auth or DDPI_PROXY_AUTH)
ddpi --proxy-auth u:p     # Require Basic/SOCKS5 auth (or set DDPI_PROXY_AUTH=u:p)
ddpi --port 8888          # Custom HTTP CONNECT port (default: 8888)
ddpi --socks-port 1080    # Custom SOCKS5 TCP port (default: 1080)
ddpi --chunk-size 32      # Set TLS record split size in bytes (8..256, default: 32)
ddpi --status             # Print JSON health/cache metrics from the running instance
ddpi --stop               # Gracefully stop the running instance
ddpi --restore            # Restore original Discord settings.json keys
ddpi --update             # Check GitHub Releases and verify SHA-256 (integrity check, not a cryptographic signature)
ddpi --install-shortcut   # Create the desktop shortcut/launcher
ddpi --version            # Print version
```

## Building from source

Requires Rust 1.75+:

```sh
cargo test
cargo build --release
```

The compiled binary is written to `target/release/ddpi` (`.exe` on Windows).

## Tested Networks

| Provider | Date | Version | DPI Block | Text | Voice | Mode |
|---|---|---|---|---|---|---|
| Vodafone TR | 2026-12-21 | v1.4 | Yes | Pass | Pass (direct UDP) | `record-32` |
| Superonline | — | — | — | Not tested | Not tested | — |
| Turk Telekom | — | — | — | Not tested | Not tested | — |
| TurkNet | — | — | — | Not tested | Not tested | — |

## License

[GPL-3.0](LICENSE)
