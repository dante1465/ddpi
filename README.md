# discord-bypass

[English](README.md) | [Türkçe](README.tr.md)

A minimal local HTTP CONNECT proxy written in Rust that lets the desktop Discord client connect on networks with SNI-based DPI filtering, without a VPN or system-wide proxy changes.

## How it works

1. Resolves Discord hostnames over HTTPS (Cloudflare `1.1.1.1` DoH, falling back to Google `8.8.8.8` DoH and system DNS) with an in-memory LRU cache and multi-IP failover.
2. Splits outbound TLS `ClientHello` handshake records into 32-byte TLS records in a single write.
3. Launches the installed Discord client (`Discord`, `DiscordPTB`, or `DiscordCanary`) with `--proxy-server=http://127.0.0.1:8888 --disable-quic` and sets `DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS: 1` in `settings.json` so the updater does not stall.
4. Shuts itself down automatically after 5 minutes with zero active connections.

No system proxy settings, network adapters, or kernel drivers are modified. Other applications and games are untouched.

## Usage

Download the binary for your OS from [Releases](../../releases) and run it:

- **Windows:** Double-click `discord-bypass-windows-x64.exe` (runs without a console window).
- **Linux / macOS:**
  ```sh
  chmod +x discord-bypass-*
  ./discord-bypass-*
  ```

### CLI flags

```sh
discord-bypass --no-launch   # Start the proxy without launching Discord
discord-bypass --status      # Print JSON health/cache metrics from the running instance
discord-bypass --stop        # Gracefully stop the running instance
```

## Building from source

Requires Rust 1.75+:

```sh
cargo test
cargo build --release
```

The compiled binary is written to `target/release/discord-bypass` (`.exe` on Windows).

## License

[MIT](LICENSE)
