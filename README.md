# nsvpn-warp

**Run chosen apps inside their own network namespace, where free Cloudflare WARP is the only way out.**

![Status: beta](https://img.shields.io/badge/status-beta-yellow)
![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-blue)
![Rust 1.95+](https://img.shields.io/badge/rust-1.95%2B-orange)
![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey)
![Tunnel: WARP | MASQUE | WireGuard](https://img.shields.io/badge/tunnel-WARP%20%7C%20MASQUE%20%7C%20WireGuard-informational)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## What is nsvpn-warp?

A normal VPN sends **all** your traffic through the tunnel. If the tunnel drops, apps quietly fall back to your real connection.

nsvpn-warp puts each app group in a closed-off network (a Linux network namespace). Each namespace gets its own free WARP account and tunnel. The rest of the PC keeps the normal connection.

| | Normal VPN app | nsvpn-warp |
|---|---|---|
| Which apps use the tunnel | All of them | Only the ones you add |
| If the tunnel drops | Apps show your real IP | Apps inside lose internet (kill switch) |
| Cost | Paid account | Free Cloudflare WARP |
| ISP blocks WireGuard | Stops working | Switch to `tunnel=masque` (looks like HTTPS) |

**nsvpn-warp or pvpn?** They are two separate programs by the same author. Pick one:

| | nsvpn-warp (this repo) | [pvpn](https://github.com/Muzasio/pvpn) |
|---|---|---|
| VPN account | **Not needed:** free Cloudflare WARP | **Needed:** your own provider (for example ProtonVPN) |
| Tunnel | WARP, WARP over HTTPS (MASQUE), or your own WireGuard file | Your provider's OpenVPN or WireGuard files |
| Separate groups of apps | Many namespaces, each with its own IP | One VPN at a time |
| Menu | Window + commands | Tray icon + keyboard menu |
| Written in | Rust | Bash + Python |
| Choose it when | You want free, hidden IPs per app, or your ISP blocks VPNs | You already pay for a VPN and want only some apps on it |

![nsvpn-warp window: one namespace connected through WARP, with Discord and Stremio inside](docs/images/gui.png)

## Features

- **Per-app namespaces:** each namespace has its own WARP identity, IP and tunnel.
- **Kill switch by design:** the tunnel is the only route out of the namespace. No tunnel, no internet.
- **Three tunnel types:** free WARP (WireGuard), WARP over HTTPS (MASQUE, via usque) or your own WireGuard file.
- **Window and CLI:** a small window with one password prompt, or plain commands.
- **Diagnose and Repair:** tests each part in order, names the one that fails, and tries fixes.
- **Watchdog service:** repairs a dead tunnel, and can start namespaces at boot or stop them when apps close.
- **Per-namespace rules:** DNS, IPv6, LAN access, port forwards, blocked ports/IPs and speed limits.
- **Privacy options:** a private empty home folder, or hidden folders, for apps inside.
- **Least privilege:** apps run as you, never as root. usque runs as `nobody` with only CAP_NET_ADMIN.

## How it works

```mermaid
flowchart LR
    A[App] --> B[Network namespace]
    B --> C{Tunnel}
    C -->|warp| D[WireGuard to WARP]
    C -->|masque| E[usque HTTPS to WARP]
    C -->|wireguard| F[Your WireGuard server]
    D --> G[Internet]
    E --> G
    F --> G
    H[Watchdog] -.checks and repairs.-> C
    I[Rest of the PC] --> J[Normal connection]
```

## Quick start

**1. Requirements**

- Linux with systemd and WireGuard in the kernel (5.6 or newer)
- `sudo` rights on your user
- Optional, for `tunnel=masque`: [usque](https://github.com/Diniboy1123/usque) in `/usr/bin` or `/usr/local/bin`, owned by root (Arch: AUR package `usque`)

**2. Install**

```bash
git clone https://github.com/Muzasio/nsvpn-warp.git
cd nsvpn-warp
./install.sh
```

Run it as your normal user, not with `sudo`. It asks for your password once. Then it installs the missing packages, builds the program and adds **nsvpn-warp** to the app menu (Network).

**3. Use it**

Open **nsvpn-warp** from the app menu, or use the commands. Run every command as your normal user: the tool calls `sudo` itself.

```bash
nsvpn-warp ns add warp --accept-tos
nsvpn-warp app add warp firefox -- firefox
nsvpn-warp run warp firefox
```

`--accept-tos` accepts the Cloudflare WARP terms of service for the new free account.

**Installer options**

| Option | What it does |
|---|---|
| *(none)* | Install, or update if already installed |
| `--watchdog` | Also turn the watchdog service on (starts at boot) |
| `--no-system` | Don't install system packages |
| `--yes` | Don't ask questions |
| `--dry-run` | Show what would be done, change nothing |
| `--uninstall` | Remove the program, keep namespaces and settings |
| `--uninstall --purge` | Also delete every namespace, its WARP account and all settings |

**Update:** run `git pull` in the nsvpn-warp folder, then `./install.sh` again.

**Remove nsvpn-warp**

```bash
./install.sh --uninstall --purge
```

Leave out `--purge` to keep your namespaces and settings.

**Manual install (without the installer)**

System packages:

| Distro | Command |
|---|---|
| Arch | `sudo pacman -S --needed iproute2 wireguard-tools util-linux curl nftables polkit libnotify rust` |
| Debian / Ubuntu | `sudo apt install iproute2 wireguard-tools util-linux curl nftables pkexec libnotify-bin cargo` |
| Fedora | `sudo dnf install iproute iproute-tc wireguard-tools util-linux curl nftables polkit libnotify cargo` |

The program needs Rust 1.95 or newer. If your distro's Rust is older, install it with [rustup](https://rustup.rs).

```bash
cargo build --release --locked
sudo install -o root -g root -m 755 target/release/nsvpn-warp /usr/local/bin/nsvpn-warp
sudo install -o root -g root -m 644 data/org.nsvpn-warp.policy /usr/share/polkit-1/actions/
sudo install -o root -g root -m 644 data/nsvpn-warp.service /etc/systemd/system/
sudo systemctl daemon-reload
```

The program must be root-owned. It refuses to ask for root when run from a folder your user can write to (for example `target/`). Otherwise another program running as you could swap it and get root.

**Commands**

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

## Status

- **Tested:** Arch-based Linux (KDE Plasma, Wayland). `tunnel=masque` over HTTP/2 (warp=on, no leak when usque is stopped), namespaces, apps, Run, Check, LAN, port forwards, the window, the watchdog service, Diagnose and Repair, installer dry-run (install and uninstall). 35 unit tests pass.
- **Not tested yet:** `tunnel=wireguard` with a provider file, Debian/Ubuntu, Fedora, GNOME and other desktops, watchdog restart after `pkill usque`.

## Versions

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.

## License

[MIT](LICENSE)
