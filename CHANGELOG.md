# Changelog

All versions of nsvpn-warp. Newest first.

## 0.1.0 (2026-12-15) — first public version, beta

**Added**

- Per-app network namespaces, each with its own free Cloudflare WARP account and IP.
- Three tunnel types: `warp` (WireGuard), `masque` (WARP over HTTPS, via usque) and `wireguard` (your own file).
- Kill switch by design: the tunnel is the only route out of a namespace.
- Window (`nsvpn-warp gui`) with one password prompt, and a full command line.
- `check`, `diagnose` and `repair` commands.
- Watchdog service: repairs dead tunnels, optional start at boot and stop when apps close.
- Per-namespace settings: DNS, IPv6, MTU, LAN access, port forwards, blocked ports and IPs, speed limits, private home, hidden folders.
- Installer (`install.sh`) with install, update, uninstall, purge and dry-run.
