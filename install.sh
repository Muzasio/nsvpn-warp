#!/usr/bin/env bash
# nsvpn-warp installer
#
#   ./install.sh                     build and install everything (asks for sudo once)
#   ./install.sh --yes               don't ask questions
#   ./install.sh --watchdog          also turn the watchdog service on (starts at boot)
#   ./install.sh --no-system         skip system packages
#   ./install.sh --dry-run           print what would be done, change nothing
#   ./install.sh --uninstall         remove the program, policy, service and menu entry (keeps namespaces)
#   ./install.sh --uninstall --purge also delete every namespace, its WARP account and all settings
#
# Double-click works too: without a terminal it reopens itself in one (for the password).
# Builds as you; only the copy into system folders uses sudo.

# ------------------------------------------------------------------ 0. safety
set -euo pipefail

# ------------------------------------------------------------------ 1. settings
APP_NAME="nsvpn-warp"
APP_TITLE="nsvpn-warp"
APP_COMMENT="Run apps inside their own WARP tunnel"
BIN="/usr/local/bin/$APP_NAME"
POLICY="/usr/share/polkit-1/actions/org.nsvpn-warp.policy"
UNIT_NAME="nsvpn-warp.service"
UNIT="/etc/systemd/system/$UNIT_NAME"
DESKTOP="/usr/local/share/applications/$APP_NAME.desktop"
STATE_DIRS=("/etc/$APP_NAME" "/var/lib/$APP_NAME")
# Programs the tool calls, and the package that gives each one (pacman / apt / dnf / zypper).
NEEDS="ip:iproute2:iproute2:iproute:iproute2
wg:wireguard-tools:wireguard-tools:wireguard-tools:wireguard-tools
setpriv:util-linux:util-linux:util-linux:util-linux
curl:curl:curl:curl:curl
nft:nftables:nftables:nftables:nftables
tc:iproute2:iproute2:iproute-tc:iproute2
pkexec:polkit:pkexec:polkit:polkit
notify-send:libnotify:libnotify-bin:libnotify:libnotify-tools
cargo:rust:cargo:cargo:cargo"

# ------------------------------------------------------------------ 2. paths
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ------------------------------------------------------------------ 3. options
YES=0; NO_SYSTEM=0; DRY=0; UNINSTALL=0; PURGE=0; WATCHDOG=0
for arg in "$@"; do
    case "$arg" in
        -y|--yes)     YES=1 ;;
        --no-system)  NO_SYSTEM=1 ;;
        --dry-run)    DRY=1 ;;
        --uninstall)  UNINSTALL=1 ;;
        --purge)      PURGE=1 ;;
        --watchdog)   WATCHDOG=1 ;;
        -h|--help)    sed -n '2,/^[^#]/p' "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)            echo "Unknown option: $arg (try --help)"; exit 1 ;;
    esac
done

# ------------------------------------------------------------------ 4. double-click: reopen in a terminal
if [ ! -t 0 ] && [ -z "${NSVPN_IN_TERM:-}" ]; then
    for t in konsole gnome-terminal kgx xfce4-terminal xterm; do
        if command -v "$t" >/dev/null 2>&1; then
            export NSVPN_IN_TERM=1
            # shellcheck disable=SC2016  # single quotes on purpose: the inner bash expands them
            case "$t" in
                konsole)        exec konsole --hold -e "$0" "$@" ;;
                gnome-terminal) exec gnome-terminal -- bash -c '"$0" "$@"; read -r -p "Press Enter to close"' "$0" "$@" ;;
                kgx)            exec kgx -- bash -c '"$0" "$@"; read -r -p "Press Enter to close"' "$0" "$@" ;;
                *)              exec "$t" -hold -e "$0" "$@" ;;
            esac
        fi
    done
    echo "Open a terminal and run: $0" >&2
    exit 1
fi

# ------------------------------------------------------------------ 5. output helpers
if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; C=$'\e[36m'; N=$'\e[0m'; else B=''; G=''; Y=''; R=''; C=''; N=''; fi
step() { echo; echo "${B}${C}==>${N}${B} $*${N}"; }
ok()   { echo "  ${G}✓${N} $*"; }
warn() { echo "  ${Y}!${N} $*"; }
die()  { echo "  ${R}✗ $*${N}" >&2; exit 1; }
run()  { if [ "$DRY" = 1 ]; then echo "  [dry-run] $*"; else "$@"; fi; }
ask()  {
    [ "$YES" = 1 ] || [ "$DRY" = 1 ] && return 0
    read -r -p "  $1 [Y/n] " a
    case "$a" in [nN]*) return 1 ;; esac
}

# ------------------------------------------------------------------ 6. checks before anything changes
[ "$PURGE" = 0 ] || [ "$UNINSTALL" = 1 ] || die "--purge only works together with --uninstall."
[ "$(uname -s)" = "Linux" ] || die "This installer is for Linux."
[ "$(id -u)" -ne 0 ] || die "Run as your normal user, not root (sudo is used only where needed)."
[ -f "$SRC_DIR/Cargo.toml" ] || die "Cargo.toml not found next to install.sh."
command -v sudo >/dev/null 2>&1 || die "sudo is needed."
if [ "$DRY" = 0 ]; then
    step "Asking for your password once (sudo)"
    sudo -v || die "sudo failed."
    # keep sudo alive while we work
    ( while true; do sudo -n true 2>/dev/null; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) &
    KEEP=$!
    trap 'kill "$KEEP" 2>/dev/null || true' EXIT
fi

# ------------------------------------------------------------------ 7. uninstall
installed_names() {
    [ -x "$BIN" ] || return 0
    local s=(sudo); [ "$DRY" = 1 ] && s=(sudo -n)   # dry-run never asks for a password
    "${s[@]}" "$BIN" ns list 2>/dev/null | awk 'NF>=2 && $1 !~ /^No$/ {print $1}' || true
}

if [ "$UNINSTALL" = 1 ]; then
    step "Removing $APP_TITLE"
    if [ "$PURGE" = 1 ]; then
        ask "Delete EVERY namespace, its apps and its WARP account?" || die "stopped."
    fi
    if systemctl list-unit-files "$UNIT_NAME" >/dev/null 2>&1 && [ -f "$UNIT" ]; then
        run sudo systemctl disable --now "$UNIT_NAME" 2>/dev/null || true
        ok "watchdog service stopped"
    fi
    for ns in $(installed_names); do
        if [ "$PURGE" = 1 ]; then
            run sudo "$BIN" ns del "$ns" --force || warn "could not delete $ns"
        else
            run sudo "$BIN" down "$ns" --force || warn "could not stop $ns"
        fi
    done
    ok "namespaces $([ "$PURGE" = 1 ] && echo deleted || echo stopped)"
    run sudo rm -f "$BIN" "$POLICY" "$UNIT" "$DESKTOP"
    run sudo systemctl daemon-reload
    command -v update-desktop-database >/dev/null 2>&1 && run sudo update-desktop-database -q "$(dirname "$DESKTOP")" 2>/dev/null || true
    ok "removed program, password policy, service and menu entry"
    if [ "$PURGE" = 1 ]; then
        run sudo rm -rf "${STATE_DIRS[@]}"
        ok "removed settings and private homes (${STATE_DIRS[*]})"
    else
        ok "kept namespaces and settings in ${STATE_DIRS[0]} (add --purge to delete them)"
    fi
    exit 0
fi

# ------------------------------------------------------------------ 8. system packages (only missing ones)
detect_pm() {
    for pm in pacman apt-get dnf zypper; do
        command -v "$pm" >/dev/null 2>&1 && { echo "$pm"; return; }
    done
    echo none
}
PM="$(detect_pm)"
col=0
case "$PM" in pacman) col=2 ;; apt-get) col=3 ;; dnf) col=4 ;; zypper) col=5 ;; esac
missing=()
while IFS=: read -r prog p_pacman p_apt p_dnf p_zypper; do
    command -v "$prog" >/dev/null 2>&1 && continue
    case "$col" in 2) missing+=("$p_pacman") ;; 3) missing+=("$p_apt") ;; 4) missing+=("$p_dnf") ;; 5) missing+=("$p_zypper") ;; *) missing+=("$prog") ;; esac
done <<< "$NEEDS"
step "System packages"
if [ "${#missing[@]}" -eq 0 ]; then
    ok "everything needed is already installed"
elif [ "$NO_SYSTEM" = 1 ] || [ "$PM" = none ]; then
    warn "missing: ${missing[*]} (install them yourself)"
else
    mapfile -t missing < <(printf '%s\n' "${missing[@]}" | sort -u)
    ask "Install with sudo: ${missing[*]} ?" || die "stopped. Run with --no-system to skip this step."
    case "$PM" in
        pacman)  run sudo pacman -S --needed --noconfirm "${missing[@]}" ;;
        apt-get) run sudo apt-get install -y "${missing[@]}" ;;
        dnf)     run sudo dnf install -y "${missing[@]}" ;;
        zypper)  run sudo zypper --non-interactive install "${missing[@]}" ;;
    esac
    ok "installed: ${missing[*]}"
fi

# ------------------------------------------------------------------ 9. build (as you, not root)
step "Building (release)"
command -v cargo >/dev/null 2>&1 || die "cargo not found."
run cargo build --release --locked --manifest-path "$SRC_DIR/Cargo.toml"
NEW="$SRC_DIR/target/release/$APP_NAME"
[ "$DRY" = 1 ] || [ -x "$NEW" ] || die "build did not make $NEW"
ok "built"

# ------------------------------------------------------------------ 10. install (root-owned, so it may ask for root)
step "Installing system files"
run sudo install -o root -g root -m 755 "$NEW" "$BIN"
run sudo install -o root -g root -m 644 "$SRC_DIR/data/org.nsvpn-warp.policy" "$POLICY"
run sudo install -o root -g root -m 644 "$SRC_DIR/data/$UNIT_NAME" "$UNIT"
run sudo systemctl daemon-reload
ok "program:  $BIN"
ok "password policy: $POLICY"
ok "watchdog service: $UNIT"

# ------------------------------------------------------------------ 11. menu entry
step "Menu entry"
if [ "$DRY" = 0 ]; then
    tmp="$(mktemp)"
    cat > "$tmp" <<DESKTOP
[Desktop Entry]
Type=Application
Name=$APP_TITLE
GenericName=Per-app VPN
Comment=$APP_COMMENT
Exec=$BIN gui
Icon=network-vpn
Terminal=false
Categories=Network;Security;
Keywords=vpn;warp;wireguard;namespace;torrent;privacy;
StartupWMClass=$APP_NAME
DESKTOP
    sudo install -D -o root -g root -m 644 "$tmp" "$DESKTOP"
    rm -f "$tmp"
    command -v update-desktop-database >/dev/null 2>&1 && sudo update-desktop-database -q "$(dirname "$DESKTOP")" 2>/dev/null || true
else
    echo "  [dry-run] write $DESKTOP"
fi
ok "menu: Network → $APP_TITLE"

# ------------------------------------------------------------------ 12. watchdog
step "Watchdog service"
if systemctl is-active --quiet "$UNIT_NAME"; then
    run sudo systemctl restart "$UNIT_NAME"
    ok "running: restarted with the new version"
elif [ "$WATCHDOG" = 1 ]; then
    run sudo systemctl enable --now "$UNIT_NAME"
    ok "on (also starts at boot)"
else
    ok "installed but off. Turn on in the window (top bar) or: $APP_NAME watchdog on"
fi

# ------------------------------------------------------------------ 13. check
step "Checking"
if [ "$DRY" = 0 ]; then
    "$BIN" --version >/dev/null || die "the installed program does not start"
    st="$(sudo "$BIN" watchdog status)" || die "the installed program refused to run as root"
    ok "$("$BIN" --version), $st"
fi

echo
[ "$DRY" = 0 ] || { echo "${Y}${B}Dry run: nothing was changed.${N}"; exit 0; }
echo "${G}${B}Installed.${N} Open it from the menu (Network → $APP_TITLE) or run: ${B}$APP_NAME gui${N}"
echo "Remove later with: ./install.sh --uninstall   (add --purge to also delete namespaces and settings)"
