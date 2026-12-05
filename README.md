# nsvpn-warp

**Run chosen apps inside their own network namespace, where free Cloudflare WARP is the only way out.**

Each namespace gets its own free WARP account and WireGuard tunnel. Apps you add to a namespace see only that tunnel. The rest of the PC keeps the normal connection. If the tunnel stops, apps inside lose internet instead of leaking your IP.

## Requirements

- Linux with WireGuard in the kernel (5.6 or newer)
- `iproute2`, `wireguard-tools`, `util-linux` (`setpriv`), `curl`, `sudo`, `polkit` (for the window)
- Rust 1.80+ to build
- Optional, for `tunnel=masque`: [usque](https://github.com/Diniboy1123/usque) in `/usr/bin` or `/usr/local/bin`, owned by root (Arch: AUR package `usque`; others: build from its GitHub releases)

Arch / CachyOS:

```
sudo pacman -S --needed iproute2 wireguard-tools util-linux curl rust
```

Debian / Ubuntu:

```
sudo apt install iproute2 wireguard-tools util-linux curl cargo
```

## Build and install

```
git clone <repo-url> nsvpn-warp
cd nsvpn-warp
cargo build --release
sudo install -o root -g root -m 755 target/release/nsvpn-warp /usr/local/bin/nsvpn-warp
sudo install -o root -g root -m 644 data/org.nsvpn-warp.policy /usr/share/polkit-1/actions/
sudo install -o root -g root -m 644 data/nsvpn-warp.service /etc/systemd/system/
sudo systemctl daemon-reload
```

The service is the watchdog. It stays off until you turn it on (`nsvpn-warp watchdog on` or the window's top bar).

It must be installed root-owned. The tool refuses to ask for root when run from a folder your user can write to (for example `target/`), because a program running as you could then swap the binary and get root.

## Use

Run every command as your normal user. The tool calls `sudo` itself. Apps are started as you, never as root.

```
nsvpn-warp ns add warp --accept-tos
nsvpn-warp app add warp stremio -- stremio
nsvpn-warp run warp stremio
```

| Command | What it does |
|---|---|
| `gui` | Opens a small window with a button for every action. One password prompt; it locks again after 10 minutes without a click |
| `ns add <name> [--set key=value]... [--accept-tos]` | New namespace. Every setting has a default; change any with `--set` |
| `ns set <name> key=value...` | Change settings (Stop/Start to apply) |
| `ns show <name>` | Show all settings |
| `ns renew <name> --accept-tos` | New WARP identity (new IP) |
| `ns del <name> [--force]` | Delete the namespace and its WARP account |
| `ns list` | List namespaces |
| `app add <ns> <app> -- <command> [args]` | Add an app to a namespace |
| `app del <ns> <app>` | Remove an app |
| `app list [ns]` | List apps |
| `up <ns>` | Bring the tunnel up |
| `down <ns> [--force]` | Take the tunnel down. `--force` closes apps inside first |
| `status` | Tunnel state per namespace (real traffic test, not only "client runs") |
| `check <ns>` | Asks Cloudflare from inside the namespace whether WARP is on |
| `diagnose <ns>` | Tests each part in order (your internet, Cloudflare server, tunnel client, traffic, DNS) and names the one that fails |
| `repair <ns> [--accept-tos]` | Fixes the tunnel, apps keep running: restart, other MASQUE mode or WARP server, then a new identity (with `--accept-tos`). A fix that works is saved |
| `run <ns> <app>` | Start the app inside its namespace (brings the tunnel up if needed) |
| `watchdog on\|off\|status` | Turn the watchdog service on or off |

## Settings

Set when creating (`--set key=value`) or later (`ns set`). Defaults in bold.

| Key | Values | What it does |
|---|---|---|
| `tunnel` | **warp**, masque, wireguard, none | Free WARP, free WARP disguised as HTTPS (for ISPs that block or slow WARP), your own WireGuard file, or no internet at all |
| `wg_file` | /full/path.conf | Imports your WireGuard file (tunnel=wireguard). PostUp-style script lines are dropped |
| `dns` | **1.1.1.1,1.0.0.1,2606:4700:4700::1111** | 1-3 DNS servers, used through the tunnel |
| `ipv6` | **on**, off | IPv6 inside the namespace |
| `mtu` | **1280** (576-1500) | Tunnel packet size |
| `warp_port` | **2408**, 500, 1701, 4500 | WARP server port |
| `masque_mode` | **http2**, http3 | tunnel=masque: HTTP/2 over TCP 443 (hardest to block) or HTTP/3 over UDP 443 |
| `masque_sni` | **www.cloudflare.com**, cloudflareaccess.com, consumer-masque.cloudflareclient.com, or any host name | Server name (SNI) the MASQUE link shows. Some ISPs reset every link to a `cloudflareclient.com` name |
| `lan` | on, **off** | Reach home devices (private LAN ranges only) |
| `forward` | ports, e.g. 11470 | localhost:<port> on the PC opens the app's port inside |
| `block_incoming` | **on**, off | Drop incoming connections |
| `block_ports` | ports | Apps inside can't reach these ports |
| `block_ips` | IPs / CIDRs | Apps inside can't reach these addresses |
| `upload_kbit` | **0** (= no limit), 64+ | Upload speed limit |
| `download_kbit` | **0** (= no limit), 64+ | Download speed limit |
| `auto_start` | on, **off** | Start at boot (needs the watchdog service) |
| `auto_stop` | on, **off** | Stop 30 s after the last app closes (needs the service) |
| `watchdog` | **on**, off | Repair a dead tunnel: WARP tries other server IPs and ports; MASQUE restarts usque when no traffic passes, every 2nd try in the other mode. Keeps what works (needs the service) |
| `watchdog_interval` | **30** (10-3600) | Seconds between checks |
| `private_home` | on, **off** | The app gets its own empty home folder |
| `hide` | paths | Folders look empty to the app (inside home, /mnt, /media, /srv, /opt) |

| Item | Value |
|---|---|
| Config file | `/etc/nsvpn-warp/config.json` (root only, 0600) |
| Names | namespace `nsvpn-<name>`, tunnel `wgn-<name>`, LAN link `vh-<name>` / `vn-<name>` |
| Private homes | `/var/lib/nsvpn-warp/home/<name>-<uid>` |
| Watchdog log | `journalctl -u nsvpn-warp` |

## Known limits

- Namespaces are gone after a reboot. `run` or `up` builds them again.
- Only the network is isolated. A web link opened from an app opens in your normal browser, outside the tunnel.
- If the app is already running outside the namespace, a new start may hand over to that copy. Close it first.
- WARP hides your IP from peers and sites. Cloudflare still sees your IP and traffic.
- Free WARP can't choose a country.
- `tunnel=masque` runs usque as user `nobody` with only the CAP_NET_ADMIN permission. It is slower than WireGuard when WireGuard is not blocked.
- LAN access is IPv4 only.
- New WARP identities are made through `api.cloudflareclient.com`. If your ISP blocks that name, New IP and new namespaces fail until it lifts.
- Settings changes apply after Stop/Start.

## Troubleshooting

| Problem | Fix |
|---|---|
| Red "No internet" on a namespace | Click **Diagnose**. It names the part that fails and the fix |
| Diagnose: "your PC has no internet" | Not a tunnel problem. Check the cable, Wi-Fi or router |
| Diagnose: "your ISP cuts links that use this server name" | Click **Repair**: it tries the other server names and modes and keeps the one that works |
| Diagnose: "connection reset" (MASQUE) | Your ISP or Cloudflare cuts the link. Click **Repair**, or wait and retry |
| New IP fails with "connection reset" | Your ISP blocks `api.cloudflareclient.com` (registration). Keep the current identity; New IP works again when the block lifts |
| Diagnose: "Cloudflare rejects this WARP account" | Click **New IP** or **Repair** |
| Diagnose: "DNS servers do not answer" | Settings → DNS: pick another one, then Restart |
| Repair did not help | The block is on the ISP or Cloudflare side. Try again later, or switch `tunnel` (warp ↔ masque) |
| usque details | `sudo tail -25 /run/nsvpn-warp/<ns>.masque/usque.log` |

## Remove

```
nsvpn-warp ns del warp
sudo rm /usr/local/bin/nsvpn-warp
sudo systemctl disable --now nsvpn-warp.service
sudo rm /etc/systemd/system/nsvpn-warp.service
sudo rm /usr/share/polkit-1/actions/org.nsvpn-warp.policy
sudo rm -r /etc/nsvpn-warp /var/lib/nsvpn-warp
```

## License

MIT
