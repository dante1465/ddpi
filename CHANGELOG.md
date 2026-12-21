# Changelog

## v1.1
- Renamed project and binary to `ddpi`.
- Added `--chunk-size <N>`, `--port <N>`, and `--version` CLI flags.
- Added `--update` on-demand self-updater via GitHub Releases.
- Added automatic first-run desktop shortcut creation (`--install-shortcut`).
- Updated `README.md` and `README.tr.md` with comparison table and clear non-VPN/non-driver scope.

## v1.0
- Initial pure Rust release with DoH (`1.1.1.1` / `8.8.8.8` / system DNS), multi-IP failover, 32-byte TLS record splitting, `socket2` TCP Keep-Alive, `BytesMut` zero-copy buffers, and Windows/Linux/macOS Discord launcher.
