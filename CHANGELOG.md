# Changelog

## 4.1.0 — 2026-12-06

Unified the phone/Termux and PC editions into one cross-platform project.

### Merged Android/Termux fixes

- Reduced Termux ping-sweep concurrency to six simultaneous pings, staying
  safely below Android's phantom-process limit.
- Run ping, ARP and gateway discovery sequentially on Termux instead of
  stacking child processes.
- Prefer Wi-Fi/Ethernet interfaces and strongly deprioritize Android
  mobile-data interfaces such as `rmnet*`, `ccmni*` and `tun*`.
- Upload chat photos through the chunked file-upload path instead of sending
  large base64 images inside messages.
- Improved image previews, lightbox behaviour, file cards and file counts.
- Allow room and admin PINs to be cleared from Settings.
- Keep message rename/delete actions in sync for uploaded chat images.
- Reset per-room message cursors when switching rooms or toggling pinned view.

### Kept from the PC edition

- Windows, macOS and Linux network discovery and ping/ARP/gateway parsing.
- Startup prints every usable LAN address, including the USB-tether address.
- Cross-platform storage reporting and Python launcher selection.
- Windows Firewall and USB-tethering guidance.

### Project packaging

- Added a proper README, package metadata, runtime-data `.gitignore`, launchers,
  a smoke test and GitHub Actions CI.
- `PORT` and `HOST` can now be set through environment variables.
- Restored `Cache-Control: no-store` for the app shell so browsers do not keep
  serving a stale UI after an update.
