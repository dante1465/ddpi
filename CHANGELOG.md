# Changelog

## v1.2
- Added multi-strategy packet splitting (`--mode`: `record-32`, `record-16`, `sni-split`, `tcp-frag-2`, `combo`).
- Added SOCKS5 + UDP Associate server on `127.0.0.1:1080` (`--socks-port`) for WebRTC / voice traffic.
- Added `--auto` strategy discovery & persistent config caching.
- Added cross-platform System Tray icon and menu (`--no-tray` to disable).
- Added `--browser` isolated browser launcher and direct download links in `README.md` / `README.tr.md`.

## v1.1
- Renamed project and binary to `ddpi`.
- Added `--chunk-size <N>`, `--port <N>`, and `--version` CLI flags.
- Added `--update` on-demand self-updater via GitHub Releases.
- Added automatic first-run desktop shortcut creation (`--install-shortcut`).
- Updated `README.md` and `README.tr.md` with comparison table and clear non-VPN/non-driver scope.

## v1.0
- Initial pure Rust release with DoH (`1.1.1.1` / `8.8.8.8` / system DNS), multi-IP failover, 32-byte TLS record splitting, `socket2` TCP Keep-Alive, `BytesMut` zero-copy buffers, and Windows/Linux/macOS Discord launcher.
