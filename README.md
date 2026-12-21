# ddpi

[English](README.md) | [Türkçe](README.tr.md)

[![Release](https://img.shields.io/github/v/release/dante1465/discord-bypass?style=flat-square)](../../releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)](#usage)

A minimal local HTTP CONNECT proxy written in Rust that lets the desktop Discord client connect on networks with SNI-based DPI filtering.

## What it is (and is not)

- **Local proxy only:** Does not encrypt traffic, does not hide your IP, and is not a VPN.
- **No admin/root required:** Runs in user space without kernel drivers or system-wide proxy changes.
- **Zero impact on other apps:** Only Discord (`Discord`, `DiscordPTB`, or `DiscordCanary`) is launched with `--proxy-server`. Games and browsers use your direct connection.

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

### CLI flags

```sh
ddpi --no-launch          # Start the proxy without launching Discord
ddpi --port 8888          # Listen on a custom local port (default: 8888)
ddpi --chunk-size 32      # Set TLS record split size in bytes (8..256, default: 32)
ddpi --status             # Print JSON health/cache metrics from the running instance
ddpi --stop               # Gracefully stop the running instance
ddpi --update             # Check GitHub Releases and update ddpi in place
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

## License

[MIT](LICENSE)
