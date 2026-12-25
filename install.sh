#!/usr/bin/env bash
# © TECHCLIN · VPS-AUTOSCRIPT (vps-autoscript) - original, readable
# VPS tunnel installer.
#
# No script password, no licence or IP check, no phone-home, no mystery
# blobs. Ubuntu distro packages, the official Xray release binary pinned by version and sha256, the
# official Hysteria2 release binary pinned by version and sha256, and
# DNSTT built here from its pinned upstream commit. The pieces Ubuntu
# does not package (a badvpn-udpgw compatible UDP gateway and the UDP 53
# multiplexer) are small original Python programs, never a binary
# downloaded from a stranger's repository. The one proprietary piece is
# the official Ookla Speedtest CLI, downloaded from Ookla pinned by
# sha256 and never bundled here; it is under Ookla's own terms, not GPL,
# and running a speed test accepts Ookla's licence and GDPR terms.
# Fail-fast throughout: if a stage breaks, the install stops there and
# says so, instead of printing success over a dead stack. The single
# exception is that Speedtest download -- a tool, not the stack -- which
# warns clearly and is retried on the first test.
#
# Stack: HAProxy in front in TCP mode (TLS 443/8443/2096/2087, HTTP
# 80/8080/8880; the reserved paths are recognised from the first
# request line and routed with PROXY protocol v2, and every other
# HTTP-style payload, however malformed or pipelined, goes to an
# original payload proxy that answers 101 to waiting apps, stays silent for apps that start SSH at once, and bridges SSH), nginx
# behind it (ACME webroot,
# tokenised client downloads, gRPC on 443/80 behind HAProxy
# and over TLS on 2053), Xray (VMess,
# VLESS, Trojan, Shadowsocks over WebSocket and gRPC, Shadowsocks
# direct on 8388 TCP/UDP, stats API for quota/IP limits), Hysteria2
# (QUIC) direct on UDP 443, port hopping over UDP 20000-30000, and on
# UDP 53 through a multiplexer that also carries DNSTT DNS-tunnel TXT
# queries for a delegated zone to OpenSSH (all at once; DNSTT itself is set
# up later from the menu, once its DNS records exist), OpenSSH,
# Dropbear, SSH over SSL and over WebSocket, OpenVPN TCP/UDP and over
# WebSocket, authenticated SOCKS5, UDP gateway on 7100/7200/7300,
# vnstat, fail2ban, chrony, haveged, sysstat,
# rclone for backups, UFW, BBR, swap, and systemd timers for limit
# enforcement, expiry pruning, autobackup, and optional auto
# reboot (6h/12h/24h/30d, off by default, owned by manage.py).
#
# Supported: Ubuntu 20.04, 22.04, 24.04 and 26.04 and
# Debian 10, 11, 12 and 13, x86_64 (fresh VPS recommended; other
# architectures are refused before anything is changed, because the
# Hysteria2 binary is pinned for amd64 only). Run as root:
#   ./install.sh
# It asks for the domain. Automation may instead pass
# --domain NAME [--email ADDRESS] [--skip-dns-check].

set -Eeuo pipefail

# The release version lives here and nowhere else. See RELEASING.md:
# bump it with CHANGELOG.md, never reuse a version, and add the exact
# code commit and this file's hash to versions.json after pushing.
SCRIPT_EDITION="vps-autoscript"
SCRIPT_VERSION="1.0.10"
# Display name only; SCRIPT_EDITION stays the internal id in the marker
# and every update/rollback check. manage.py holds the same words for
# the terminal and Telegram; this copy exists because the installer
# runs before manage.py is on the box.
SCRIPT_DISPLAY_NAME="VPS-AUTOSCRIPT"
REPO_RAW="${VPS_AUTOSCRIPT_RAW:-https://raw.githubusercontent.com/techclin/vps-autoscript/main}"
# sha256 of the component files in this repo; update these in the same
# commit whenever manage.py, ssh_ws_proxy.py, ssh_payload_proxy.py,
# telegram_bot.py, udp53_mux.py, socks5_proxy.py or openvpn_dns.py changes.
MANAGE_SHA256="b903c5da46c7d6324644305b63f994c67b30743cca1055d3e969fe6c4cbad7a8"
WS_SHA256="6cc655106eb292e8b0da00cbe2f38b770f16bd80c10bc675a6562db5a3d0714a"
TELEGRAM_SHA256="b12706baefc9f1e3cb0f6df38666a20e9d370d82de7820d98b335bc07c368ad7"
UDP53_SHA256="978c4dcd8d35fd330e22f2773d924d8dc250123b014fd6ba1c56492ac32547b7"
PAYLOAD_SHA256="2bf0b559a8ebc35d5d7ba555f9d537b47302e68a2d2f87ed789c06a2227b8108"
SOCKS_SHA256="c45902bf8dc8bc64184159d1d67db1b4480ada71706b336952a407029ee9dd77"
OPENVPN_DNS_SHA256="4e8d334a61b06e790dcc56b52dbf07e97949788ada63dd53a711526571a62338"

# Upstream tunnel daemons, pinned exactly. Hysteria2 v2.14.1 (MIT), the
# plain linux-amd64 asset (not the AVX build, which older VPS CPUs cannot
# run); the hash is checked before the binary is moved into place, and a
# rerun whose installed binary already matches downloads nothing.
HYSTERIA_VERSION="v2.14.1"
HYSTERIA_URL="https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.1/hysteria-linux-amd64"
HYSTERIA_SHA256="365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"

# Xray-core, pinned exactly like Hysteria2. The official XTLS
# installer is deliberately NOT run any more: it installs whatever
# upstream released that day, and a future Xray removing a transport
# or outbound this script renders would break fresh installs and
# updates the same day. The official release zip is downloaded to a
# temp file, hash-checked against the pin below (which matches
# upstream's own .dgst for the asset), and the binary and geo data
# inside are hash-checked again before any of them is renamed into
# place, so a cut or swapped download leaves the installed Xray
# byte-identical. Bump version and all four hashes together, only
# after the new release has passed a fresh-install traffic test.
XRAY_VERSION="v26.12.22"
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip"
XRAY_ZIP_SHA256="70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"
XRAY_BIN_SHA256="1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd"
XRAY_GEOIP_SHA256="0e5380f9386523be10408024796895cf020c723f5983beb16776ea6db697ed6a"
XRAY_GEOSITE_SHA256="4abb2103fb786456108124e82271ea99ca6f9dd109937f33e7181da614f295ba"
# DNSTT by David Fifield (CC0 / public domain), built from source here:
# the tag is what is cloned and the commit is what is verified, so a
# moved tag cannot slip different code in.
DNSTT_REPO="https://www.bamsoftware.com/git/dnstt.git"
DNSTT_TAG="v1.20260501.0"
DNSTT_COMMIT="0c5c52a57d899c05428c116898941761a2ed83c2"
# Official Go toolchain, only for distros that package no Go new
# enough for DNSTT (Debian 10/11/12): downloaded into a temp
# directory for that one build, hash-checked, then removed.
GO_VERSION="1.23.12"
GO_TARBALL_URL="https://go.dev/dl/go1.23.12.linux-amd64.tar.gz"
GO_TARBALL_SHA256="d3847fef834e9db11bf64e3fb34db9c04db14e068eeb064f49af747010454f90"
# Official Ookla Speedtest CLI 1.2.0 (x86_64 static), for the speed test
# in the menu, Telegram and, where it exists, the web panel. Proprietary
# software under Ookla's own terms -- not GPL, and never bundled in this
# repo; running a test accepts Ookla's licence and GDPR terms. Pinned by
# the sha256 of the tarball and of the binary inside it; manage.py carries
# the same two for its first-use retry, so update all of them together.
SPEEDTEST_VERSION="1.2.0"
SPEEDTEST_URL="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz"
SPEEDTEST_SHA256="5690596c54ff9bed63fa3732f818a05dbc2db19ad36ed68f21ca5f64d5cfeeb7"
SPEEDTEST_BIN_SHA256="31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051"

DOMAIN="${DOMAIN:-}"
EMAIL="${EMAIL:-}"
SKIP_DNS_CHECK=0
LOG_FILE="/var/log/vps-autoscript-install.log"
STATE_DIR="/etc/vps-autoscript"
LIB_DIR="/usr/local/lib/vps-autoscript"
TLS_DIR="$STATE_DIR/tls"
# Every port this script serves to the internet. manage.py carries
# the same lists for the Ports menu (a test holds them together);
# here they are for verification. Loopback backends
# (10001-10016, 10053, 10080, 10085, 7100/7200/7300) are deliberately
# absent. The Hysteria2 hopping range 20000-30000/udp is a NAT
# redirect below; it has no listening socket of its own.
PUBLIC_TCP=(22 80 109 143 443 445 777 1080 1081 1194 2053 2087 2096 2222 2223 3128
            8080 8388 8443 8880)
PUBLIC_UDP=(53 443 1194 8388)

# The exact file being run, remembered before anything can change
# directory. Piped in on stdin there is no such file (BASH_SOURCE is
# not $0 then), and the version marker says so with a null hash
# instead of hashing whatever happens to sit in the working directory.
INSTALLER_PATH="${BASH_SOURCE[0]:-}"
if [[ -z "$INSTALLER_PATH" || "$INSTALLER_PATH" != "$0" || ! -f "$INSTALLER_PATH" ]]; then
    INSTALLER_PATH=""
elif [[ "$INSTALLER_PATH" != /* ]]; then
    INSTALLER_PATH="$PWD/$INSTALLER_PATH"
fi
# Written only after verification passes, atomically: a failed install
# never updates the marker, so it always names the last verified one.
write_version_marker() {
    local hash="" hash_json="null" tmp
    if [[ -n "$INSTALLER_PATH" && -f "$INSTALLER_PATH" ]]; then
        hash="$(sha256sum -- "$INSTALLER_PATH" | awk '{print $1}')"
        [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || hash=""
    fi
    [[ -n "$hash" ]] && hash_json="\"$hash\""
    tmp="$(mktemp "$STATE_DIR/.version.json.XXXXXX")"
    printf '{\n  "edition": "%s",\n  "version": "%s",\n  "installer_sha256": %s,\n  "installed_at": "%s"\n}\n' \
        "$SCRIPT_EDITION" "$SCRIPT_VERSION" "$hash_json" \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$STATE_DIR/version.json"
}

# The same header the terminal menu shows, plain (no colour: this also
# lands in the install log): VPS art with © TECHCLIN block letters right
# of it at 74 columns and up, the VPS art with plain branding at 64-73,
# and no big art below that. The version is this installer's own. A
# width may be passed in (the tests do); otherwise the terminal is asked
# directly, because stdout here is a pipe into tee.
print_header() {
    local width="${1:-}"
    if [[ -z "$width" && -r /dev/tty ]]; then
        width="$(stty size < /dev/tty 2>/dev/null | awk '{print $2}')" || width=""
    fi
    [[ "$width" =~ ^[0-9]+$ ]] || width=80
    printf '\n'
    if (( width >= 74 )); then
        printf '%s\n' \
            '██╗   ██╗██████╗ ███████╗    © █████ ████  ███ █  █  ███ █    ███ █  █' \
            '██║   ██║██╔══██╗██╔════╝        █   ███  █    ████ █    █     █  ██ █' \
            '██║   ██║██████╔╝███████╗        █   █    █    █  █ █    █     █  █ ██' \
            '╚██╗ ██╔╝██╔═══╝ ╚════██║        █   ████  ███ █  █  ███ ████ ███ █  █'
        printf ' ╚████╔╝ ██║     ███████║    %s [ v%s ]\n' \
            "$SCRIPT_DISPLAY_NAME" "$SCRIPT_VERSION"
        printf '%s\n' '  ╚═══╝  ╚═╝     ╚══════╝    Xray · SSH · Hysteria2 · DNSTT'
    elif (( width >= 64 )); then
        printf '%s\n' \
            '██╗   ██╗██████╗ ███████╗' \
            '██║   ██║██╔══██╗██╔════╝    © TECHCLIN'
        printf '██║   ██║██████╔╝███████╗    %s\n' "$SCRIPT_DISPLAY_NAME"
        printf '╚██╗ ██╔╝██╔═══╝ ╚════██║    [ v%s ]\n' "$SCRIPT_VERSION"
        printf '%s\n' \
            ' ╚████╔╝ ██║     ███████║    Xray · SSH · Hysteria2 · DNSTT' \
            '  ╚═══╝  ╚═╝     ╚══════╝'
    else
        printf '© TECHCLIN\n%s\n[ v%s ]\n' \
            "$SCRIPT_DISPLAY_NAME" "$SCRIPT_VERSION"
        if (( width >= 30 )); then
            printf '%s\n' 'Xray · SSH · Hysteria2 · DNSTT'
        fi
    fi
}

log()  { printf '\n==> %s\n' "$*"; }

# Step-by-step screens on a real terminal only: each phase clears the
# screen and shows the header, Step N of 19 and a progress bar, with
# only that step's live log under it. The full log still goes to
# LOG_FILE through tee exactly as before; detached/non-tty runs and
# TERM=dumb get the plain log with no escape codes at all. A failure
# never clears: on_error prints on the step screen that failed.
STEP_N=0
STEP_TOTAL=19
STEP_TTY=0
if [[ -t 1 && "${TERM:-}" != "dumb" ]] && ( : <> /dev/tty ) 2>/dev/null; then
    STEP_TTY=1
fi
step() {
    STEP_N=$((STEP_N + 1))
    if [[ $STEP_TTY -eq 1 ]]; then
        local filled=$((STEP_N * 30 / STEP_TOTAL)) bar="" i
        for ((i = 0; i < 30; i++)); do
            if (( i < filled )); then bar+="█"; else bar+="░"; fi
        done
        printf '\033[2J\033[H' > /dev/tty
        print_header > /dev/tty
        printf '\n  %s\n  [%s] %s/%s\n' "Step $STEP_N of $STEP_TOTAL — $*" "$bar" \
            "$STEP_N" "$STEP_TOTAL" > /dev/tty
    fi
    log "$*"
}
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
on_error() {
    printf '\nINSTALL FAILED at line %s: %s\n' "$1" "$2" >&2
    printf 'Nothing after this point ran. Full log: %s\n' "$LOG_FILE" >&2
}
trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) DOMAIN="${2:?--domain needs a value}"; shift 2 ;;
        --email)  EMAIL="${2:?--email needs a value}"; shift 2 ;;
        --skip-dns-check) SKIP_DNS_CHECK=1; shift ;;
        -h|--help) sed -n '2,35p' "$0"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "run as root"

# OS and architecture are checked before anything is written -- no
# state/lib directories, no install log -- so a refusal really does
# leave the box exactly as found. One OS check, from ID + VERSION_ID
# (never the pretty name, so point releases like 22.04.5 still match
# 22.04). x86_64 only: the Hysteria2 binary above is pinned by hash
# for amd64; shipping an unverified arm64 hash, or silently skipping
# Hysteria2/DNSTT while the menu, checks and summary still expect
# them, would both be worse than refusing.
# shellcheck disable=SC1091
source /etc/os-release
OS_ID="${ID:-}"
OS_VERSION="${VERSION_ID:-}"
case "$OS_ID:$OS_VERSION" in
    ubuntu:20.04|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:10|debian:11|debian:12|debian:13) ;;
    *) die "unsupported OS: ${PRETTY_NAME:-unknown}. This supports Ubuntu 20.04, 22.04, 24.04 and 26.04 and Debian 10, 11, 12 and 13 only; refusing cleanly instead of half-installing." ;;
esac
if [[ "$(uname -m)" != "x86_64" ]]; then
    die "unsupported architecture: $(uname -m). This supports x86_64 only (the pinned Hysteria2 binary is amd64); nothing has been changed."
fi

mkdir -p "$(dirname "$LOG_FILE")" "$STATE_DIR" "$LIB_DIR"
# 0751: nginx workers may traverse to the downloads directory (which has
# its own group), but nobody can list the state directory, and the state
# file, token and keys inside keep their own tight modes.
chmod 751 "$STATE_DIR"
exec > >(tee -a "$LOG_FILE") 2>&1
print_header
step "Checking server and domain"

log "${PRETTY_NAME} confirmed (version $OS_VERSION)"
case "$OS_ID:$OS_VERSION" in
    ubuntu:20.04|debian:10|debian:11)
        warn "${PRETTY_NAME} is end-of-life or near it: it no longer gets regular security updates. The install works, but a newer OS is the safer home for a tunnel server." ;;
esac

# No editing the install command: with no arguments the domain is asked
# for here, on the terminal even though installer output is being logged.
valid_domain() {
    [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]
}
# Opening it is the test, not its mode bits: /dev/tty is 0666 even with
# no controlling terminal (ssh without a tty, cloud-init, a detached
# run), where -r/-w pass and the first real write dies with ENXIO.
have_tty() { ( : <> /dev/tty ) 2>/dev/null; }
prompt_domain() {
    while true; do
        printf '\nDomain pointed at this server (its A record must be this VPS): ' > /dev/tty
        IFS= read -r DOMAIN < /dev/tty || die "no domain entered"
        DOMAIN="${DOMAIN//[[:space:]]/}"
        DOMAIN="${DOMAIN%.}"
        if valid_domain "$DOMAIN"; then
            return
        fi
        printf 'That does not look like a domain: %s\nTry again, for example vpn.example.com\n' "$DOMAIN" > /dev/tty
    done
}
if [[ -z "$DOMAIN" ]]; then
    have_tty || die "no domain given and no terminal to ask on; rerun interactively or pass --domain NAME"
    prompt_domain
elif ! valid_domain "$DOMAIN"; then
    if have_tty; then
        printf 'That does not look like a domain: %s\n' "$DOMAIN" > /dev/tty
        prompt_domain
    else
        die "that does not look like a domain: $DOMAIN"
    fi
fi
log "Domain: $DOMAIN"

# --- Packages: non-interactive, correct Ubuntu names, no full upgrade,
# --- no timezone change --------------------------------------------------
# Notes on names other scripts get wrong: the time daemon is "chrony"
# (not chronyd), Python is python3, stunnel is stunnel4, Dante is
# dante-server, and there is no badvpn package in Ubuntu at all.
# dig is bind9-dnsutils: the real package on 22.04/24.04, and the only
# one on 26.04, where dnsutils is merely a virtual name it provides.
# iodine (the old SlowDNS) installs disabled and stays that way: UDP 53
# belongs to the Hysteria2/DNSTT multiplexer now, and slowdns-setup.sh
# refuses while that unit exists. dante starts only once its real
# config is written below. ssl-cert provides the ssl-cert group the TLS
# keys are shared through. openssh-server is named so an old image's
# sshd (and its socket generator) is current before the SSH drop-in
# below is written; see the Match note there.
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=l
# Debian 10 and 11 are archived: their suites left deb.debian.org,
# so a stock image's sources cannot install current packages. Point
# Debian hosts at archive.debian.org, once, with the original kept
# beside each file -- said out loud, never a silent rewrite. That
# alone is not enough: a provider mirror is the trap (Linode ships
# mirrors.linode.com bullseye + bullseye-updates with the security
# suite commented out), rewriting *.debian.org hosts never touches
# it, and libc6-dev then lags the installed libc6
# (2.31-13+deb11u11 vs u14), so build-essential is uninstallable and
# the Dropbear 2019.78 default build falls back to the distro
# version. So also add any archive suite still missing -- main,
# updates and security -- in our own sources file, whatever mirror
# the provider shipped; provider sources are kept and any previous
# file of ours is backed up. Newer releases still live on the
# normal mirrors and are not touched.
if [[ "$OS_ID:$OS_VERSION" == "debian:10" || "$OS_ID:$OS_VERSION" == "debian:11" ]]; then
    for src in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
        [[ -f "$src" ]] || continue
        if grep -qE '(deb|security|ftp[0-9]*\.[a-z]+)\.debian\.org' "$src"; then
            [[ -e "$src.vps-autoscript.bak" ]] || cp "$src" "$src.vps-autoscript.bak"
            sed -i -E 's#(deb|security|ftp[0-9]*\.[a-z]+)\.debian\.org#archive.debian.org#g' "$src"
            warn "$PRETTY_NAME is archived: $src now points at archive.debian.org (original kept as $src.vps-autoscript.bak)"
        fi
    done
    case "$OS_VERSION" in
        10) ARCHIVE_CODENAME="buster"
            ARCHIVE_SECURITY_SUITE="buster/updates" ;;
        11) ARCHIVE_CODENAME="bullseye"
            ARCHIVE_SECURITY_SUITE="bullseye-security" ;;
    esac
    ARCHIVE_LIST="/etc/apt/sources.list.d/vps-autoscript-archive.list"
    ARCHIVE_SUITES=("$ARCHIVE_CODENAME" "$ARCHIVE_CODENAME-updates"
                    "$ARCHIVE_SECURITY_SUITE")
    ARCHIVE_LINES=(
        "deb [check-valid-until=no] http://archive.debian.org/debian $ARCHIVE_CODENAME main contrib non-free"
        "deb [check-valid-until=no] http://archive.debian.org/debian $ARCHIVE_CODENAME-updates main contrib non-free"
        "deb [check-valid-until=no] http://archive.debian.org/debian-security $ARCHIVE_SECURITY_SUITE main contrib non-free"
    )
    ARCHIVE_MISSING=()
    for i in 0 1 2; do
        suite="${ARCHIVE_SUITES[$i]}"
        found=0
        for src in /etc/apt/sources.list \
                /etc/apt/sources.list.d/*.list \
                /etc/apt/sources.list.d/*.sources; do
            [[ -f "$src" && "$src" != "$ARCHIVE_LIST" ]] || continue
            # Whole-file check (deb822 puts URIs and Suites on
            # separate lines); commented lines never count -- a
            # commented security suite is exactly the Linode trap.
            if awk -v suite="$suite" '
                    !/^[[:space:]]*#/ {
                        if ($0 ~ /archive\.debian\.org/) host = 1
                        for (j = 1; j <= NF; j++) {
                            word = $j; sub(/:$/, "", word)
                            if (word == suite) found = 1
                        }
                    }
                    END { exit !(host && found) }' "$src"; then
                found=1
                break
            fi
        done
        [[ $found -eq 1 ]] || ARCHIVE_MISSING+=("${ARCHIVE_LINES[$i]}")
    done
    if [[ ${#ARCHIVE_MISSING[@]} -gt 0 ]]; then
        ARCHIVE_CONTENT="# Added by vps-autoscript: Debian $OS_VERSION is archived, and the
# provider sources were missing archive.debian.org suites (without the
# security suite, libc6-dev lags the installed libc6 and build tools
# cannot install). Provider sources are kept; delete this file to undo.
$(printf '%s\n' "${ARCHIVE_MISSING[@]}")"
        if [[ ! -f "$ARCHIVE_LIST" ]] \
                || [[ "$(cat "$ARCHIVE_LIST")" != "$ARCHIVE_CONTENT" ]]; then
            if [[ -f "$ARCHIVE_LIST" \
                    && ! -e "$ARCHIVE_LIST.vps-autoscript.bak" ]]; then
                cp "$ARCHIVE_LIST" "$ARCHIVE_LIST.vps-autoscript.bak"
            fi
            printf '%s\n' "$ARCHIVE_CONTENT" > "$ARCHIVE_LIST"
            warn "$PRETTY_NAME is archived: added missing archive.debian.org suites in $ARCHIVE_LIST (provider mirror kept; any previous file kept as $ARCHIVE_LIST.vps-autoscript.bak)"
        fi
    fi
fi
step "Installing distro packages"
apt-get -o DPkg::Lock::Timeout=600 update -y
# dig is bind9-dnsutils everywhere supported except Debian 10, whose
# BIND 9.11 still calls it dnsutils (and Debian 13 has no dnsutils at
# all). Dante is packaged everywhere except Debian 13, which dropped
# it; there the SOCKS5 port is served by this script's own
# socks5_proxy.py instead (same accounts, same rules, same log).
DNS_PKG="bind9-dnsutils"
[[ "$OS_ID:$OS_VERSION" == "debian:10" ]] && DNS_PKG="dnsutils"
DANTE_PKG="dante-server"
if ! apt-cache policy dante-server 2>/dev/null | grep 'Candidate: [0-9]' >/dev/null; then
    DANTE_PKG=""
fi
apt-get -o DPkg::Lock::Timeout=600 install -y \
    ca-certificates curl wget unzip jq openssl python3 ssl-cert \
    nginx certbot haproxy dropbear openssh-server openvpn stunnel4 \
    $DANTE_PKG iodine rclone vnstat fail2ban chrony haveged sysstat \
    iptables iproute2 $DNS_PKG cron ufw logrotate rsyslog
# easy-rsa Recommends opensc, which Recommends pcscd (smart-card daemon):
# nothing here uses a smart card, and pcscd's setup failure is the one
# red herring in an otherwise clean install log. easy-rsa only Depends
# on openssl (already installed above), so install it without Recommends.
apt-get -o DPkg::Lock::Timeout=600 install -y --no-install-recommends easy-rsa

systemctl enable --now chrony haveged rsyslog
# sysstat ships with collection switched off in its defaults file.
if [[ -f /etc/default/sysstat ]]; then
    sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat
fi
systemctl enable --now sysstat || warn "sysstat service would not start; sar history is optional, continuing"
# iodine must not run just because its package arrived: UDP 53 is the
# multiplexer, and the distro iodined unit is never used here. (Our own
# legacy unit, if an older install left it running, is switched off in
# the Hysteria2 section, once its replacement is ready.)
systemctl disable --now iodined.service >/dev/null 2>&1 || true
# The distro unit starts once on package install, fails for want of a
# domain, and stays in "systemctl --failed" forever unless reset.
systemctl reset-failed iodined.service >/dev/null 2>&1 || true

# --- IPv4, forced (a dual-stack VPS must not end up configured for IPv6) --
SERVER_IPV4="$(curl -4 -fsS --max-time 10 https://api.ipify.org || true)"
if [[ ! "$SERVER_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    SERVER_IPV4="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
fi
[[ "$SERVER_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "could not detect the server IPv4"
IFACE="$(ip -4 route show default | awk '{print $5; exit}')"
[[ -n "$IFACE" ]] || die "could not detect the default network interface"
log "Server IPv4: $SERVER_IPV4 on $IFACE"

while [[ $SKIP_DNS_CHECK -eq 0 ]]; do
    mapfile -t A_RECORDS < <(dig +short A "$DOMAIN" | grep -E '^[0-9.]+$' || true)
    FOUND=0
    for record in "${A_RECORDS[@]:-}"; do
        [[ "$record" == "$SERVER_IPV4" ]] && FOUND=1
    done
    if [[ $FOUND -eq 1 ]]; then
        log "DNS check passed: $DOMAIN -> $SERVER_IPV4"
        break
    fi
    if ! have_tty; then
        die "DNS A record for $DOMAIN is '${A_RECORDS[*]:-none}', not $SERVER_IPV4. Fix DNS and wait for it to propagate, or rerun with --skip-dns-check if you know better. TLS issuance will fail until DNS is right."
    fi
    printf '\nDNS A record for %s is %s, not this server (%s).\n' \
        "$DOMAIN" "${A_RECORDS[*]:-none}" "$SERVER_IPV4" > /dev/tty
    printf 'Fix the A record, then choose: [r] retry  [d] different domain  [s] skip DNS check  [q] quit: ' > /dev/tty
    IFS= read -r DNS_CHOICE < /dev/tty || die "installation cancelled"
    case "${DNS_CHOICE,,}" in
        r|retry|"") ;;
        d|different) prompt_domain ;;
        s|skip) SKIP_DNS_CHECK=1; warn "DNS check skipped at the operator's request; TLS will fail if DNS is wrong" ;;
        q|quit) die "installation cancelled; fix DNS and rerun ./install.sh" ;;
        *) printf 'Please enter r, d, s or q.\n' > /dev/tty ;;
    esac
done

# --- Component files: local copies if present, else this repo, always
# --- hash-verified (an empty or 404 download can never slip through).
# --- Never written over the live file: the copy/download lands in a temp
# --- file in the same directory, is checked there (non-empty, pinned
# --- sha256, compiles with this box's Python -- python3 is in the apt
# --- stage above), given its mode, and only then renamed over the live
# --- file in one step. A download cut halfway, a hash mismatch or code
# --- this Python cannot run therefore changes nothing that was working;
# --- the temp file is removed and the install stops saying so. ----------
fetch_component() {
    local name="$1" expected="$2" dest="$3"
    local script_dir tmp actual
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    tmp="$(mktemp "$(dirname "$dest")/.$name.XXXXXX")"
    if [[ -s "$script_dir/$name" ]]; then
        if ! cp "$script_dir/$name" "$tmp"; then
            rm -f "$tmp"
            die "$name could not be copied from $script_dir; $dest was left unchanged"
        fi
    elif ! curl -fsSL "$REPO_RAW/$name" -o "$tmp"; then
        rm -f "$tmp"
        die "$name download failed: $REPO_RAW/$name; $dest was left unchanged"
    fi
    if [[ ! -s "$tmp" ]]; then
        rm -f "$tmp"
        die "$name downloaded empty; $dest was left unchanged"
    fi
    actual="$(sha256sum "$tmp" | awk '{print $1}')" || actual=""
    if [[ "$actual" != "$expected" ]]; then
        rm -f "$tmp"
        die "$name hash mismatch (got $actual). If you edited the component, update its sha256 in install.sh in the same commit. $dest was left unchanged"
    fi
    # compile() on the bytes, not py_compile: the same syntax check, but
    # no __pycache__ is left beside the temp file (or the live one).
    if ! python3 -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[2], "exec")' "$tmp" "$name"; then
        rm -f "$tmp"
        die "$name does not compile with this Python (see above); $dest was left unchanged"
    fi
    if ! chmod 755 "$tmp" || ! mv -f "$tmp" "$dest"; then
        rm -f "$tmp"
        die "$name verified, but could not be installed at $dest; $dest was left unchanged"
    fi
}
step "Fetching and verifying components"
fetch_component manage.py "$MANAGE_SHA256" "$LIB_DIR/manage.py"
fetch_component ssh_ws_proxy.py "$WS_SHA256" "$LIB_DIR/ssh_ws_proxy.py"
fetch_component telegram_bot.py "$TELEGRAM_SHA256" "$LIB_DIR/telegram_bot.py"
fetch_component udp53_mux.py "$UDP53_SHA256" "$LIB_DIR/udp53_mux.py"
fetch_component socks5_proxy.py "$SOCKS_SHA256" "$LIB_DIR/socks5_proxy.py"
fetch_component ssh_payload_proxy.py "$PAYLOAD_SHA256" "$LIB_DIR/ssh_payload_proxy.py"
fetch_component openvpn_dns.py "$OPENVPN_DNS_SHA256" "$LIB_DIR/openvpn_dns.py"
chmod 755 "$LIB_DIR/manage.py" "$LIB_DIR/ssh_ws_proxy.py" "$LIB_DIR/telegram_bot.py" "$LIB_DIR/udp53_mux.py" "$LIB_DIR/ssh_payload_proxy.py" "$LIB_DIR/socks5_proxy.py" "$LIB_DIR/openvpn_dns.py"
ln -sf "$LIB_DIR/manage.py" /usr/local/sbin/menu

# --- Firewall: the saved Ports setting, applied by manage.py so the
# --- installer and the menu can never disagree. The components above
# --- are fetched and hash-verified first for exactly this: outgoing
# --- always stays open, so even a closed box can fetch them, and no
# --- policy is touched before the one backend that owns it is here.
# --- No ports.json (a fresh install, or the first v1.0.3 update of an
# --- old one) means all ports open: UFW default allow incoming and
# --- outgoing, IPv4 and IPv6, this script's old per-port allows
# --- deleted -- a default policy is not tied to one protocol, so that
# --- covers TCP, UDP and ICMP, and an app the operator installs later
# --- on any free port just works. A saved choice is reapplied exactly
# --- as saved: "Script ports only" allows the exact script ports
# --- first, then default deny incoming, and a rerun never briefly
# --- opens a closed box or cuts off the session running it. Specific
# --- opened/closed ports are managed TCP+UDP exceptions in either
# --- mode. Outgoing is always default allow and forwarding ACCEPT
# --- (OpenVPN clients are NATed through this box), or tunnels and
# --- updates would break. The firewall is never reset and unrelated
# --- operator rules are never erased, so an operator's explicit rule
# --- for an unmanaged port, before.rules or custom iptables can still
# --- override the default, and a rule identical to a managed one is
# --- indistinguishable from it. UFW stays enabled either way --
# --- fail2ban, the NAT unit's boot ordering and netfilter persistence
# --- all lean on it; fail2ban bans and the SOCKS limit are INPUT
# --- jumps ahead of UFW's user chains. Internal backends are
# --- loopback-bound, never UFW-hidden, and the verification below
# --- checks that by address. The NAT rules and the hopping redirect
# --- live in nat.sh, reapplied on boot by vps-autoscript-nat.service
# --- after UFW (and by every ports change), which is our netfilter
# --- persistence (no separate netfilter-persistent to fight UFW). ----
step "Configuring UFW ports (TCP + UDP; all open by default)"
"$LIB_DIR/manage.py" ports apply

# Random path segment for client downloads, generated once and kept.
# The file is 0600; the nginx site that names it is 0640 root, so local
# tunnel accounts (nologin anyway) cannot read the token off disk.
if [[ ! -s "$STATE_DIR/download-token" ]]; then
    openssl rand -hex 16 > "$STATE_DIR/download-token"
fi
chmod 600 "$STATE_DIR/download-token"
DOWNLOAD_TOKEN="$(tr -d '[:space:]' < "$STATE_DIR/download-token")"
[[ "$DOWNLOAD_TOKEN" =~ ^[A-Za-z0-9_-]{16,}$ ]] || die "download token in $STATE_DIR/download-token is not usable"
mkdir -p "$STATE_DIR/clients"
chown root:www-data "$STATE_DIR/clients"
chmod 750 "$STATE_DIR/clients"

# --- Swap on small VPS, 0600 from the start --------------------------------
RAM_KB="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
if [[ "$RAM_KB" -lt 2097152 && -z "$(swapon --show --noheadings)" && ! -e /swapfile ]]; then
    log "Adding 1G swapfile"
    fallocate -l 1G /swapfile
    chmod 600 /swapfile
    mkswap /swapfile
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# --- Kernel tuning: forwarding always, BBR only when the kernel really
# --- offers it (a missing congestion module is a warning, not a reason
# --- to abandon an otherwise good install) -------------------------------
step "Applying sysctl settings"
modprobe tcp_bbr 2>/dev/null || true
{
    echo 'net.ipv4.ip_forward=1'
    echo 'net.ipv4.tcp_fastopen=3'
    echo 'net.core.somaxconn=8192'
    echo 'fs.file-max=1048576'
    # QUIC (Hysteria2) and the UDP 53 multiplexer ask for large socket
    # buffers; without these the kernel silently caps them far lower and
    # bursty UDP is dropped in the socket instead of delivered.
    echo 'net.core.rmem_max=16777216'
    echo 'net.core.wmem_max=16777216'
    # Sockets that never ask for a size (DNSTT behind the multiplexer,
    # the UDP gateway's flows) get 1 MiB instead of the small kernel
    # default. A ceiling, not an allocation: memory follows what is
    # actually queued.
    echo 'net.core.rmem_default=1048576'
    echo 'net.core.wmem_default=1048576'
    # At most 256 KiB unsent per TCP socket, so interactive data in a
    # shared tunnel is not stuck behind megabytes already handed to
    # the kernel in strict FIFO -- the proxy keeps the bulk in
    # userspace, where it can still interleave a ping. Dumazet's own
    # suggested order; the cost is more wakeups, which is why it is
    # 256 KiB and not 16. 128 KiB was tried live first: on a
    # 1-vCPU box it drains in tens of ms at phone speedtest rates, so
    # scheduling delays across HAProxy/Python/Dropbear showed as dips.
    echo 'net.ipv4.tcp_notsent_lowat=262144'
    # Recover from a silent PMTU black hole (1 = only once one is
    # detected; never 2, which probes from the base MSS every time).
    echo 'net.ipv4.tcp_mtu_probing=1'
    # Autotuning ceilings for a fast, far phone path (the stock 6/4 MiB
    # caps sit below its bandwidth-delay product). Ceilings, not
    # allocations -- tcp_mem still bounds the total -- and the min and
    # default fields stay at the kernel's, because inflating those
    # wastes memory on every idle socket.
    echo 'net.ipv4.tcp_rmem=4096 131072 16777216'
    echo 'net.ipv4.tcp_wmem=4096 16384 16777216'
    # A tunnel that paused resumes at its old window instead of
    # re-ramping from slow start; BBR pacing softens the burst. The
    # trade is a first flight that can overshoot if the carrier path
    # changed while idle.
    echo 'net.ipv4.tcp_slow_start_after_idle=0'
    # DNSTT: a recursive resolver uses a fresh source port per query
    # and a replied UDP flow lives 120 s, so one phone was measured
    # at 27,120 of the old 32,768 entries. 65536 is about 21 MB of
    # slab only when actually full (320 B an entry); it is insurance,
    # not a cure, and the global UDP stream timeout is deliberately
    # not lowered -- that would also hit Hysteria2, OpenVPN and the
    # UDP gateway for a DNSTT problem.
    echo 'net.netfilter.nf_conntrack_max=65536'
    if sysctl -n net.ipv4.tcp_available_congestion_control | grep -w bbr >/dev/null; then
        echo 'net.core.default_qdisc=fq'
        echo 'net.ipv4.tcp_congestion_control=bbr'
    else
        warn "kernel does not offer BBR; leaving the default congestion control"
    fi
} > /etc/sysctl.d/99-vps-autoscript.conf
modprobe nf_conntrack 2>/dev/null || true
mkdir -p /etc/modules-load.d
echo nf_conntrack > /etc/modules-load.d/vps-autoscript.conf
sysctl -p /etc/sysctl.d/99-vps-autoscript.conf
# Hash buckets to match, best effort only: the key exists once
# nf_conntrack is loaded, but a kernel or container that refuses the
# resize must not fail the install over an optimisation. Written into
# the sysctl file only after the live write worked, so a rerun or a
# reboot re-applies exactly what this box accepted.
if [[ -w /proc/sys/net/netfilter/nf_conntrack_buckets ]] \
        && sysctl -q -w net.netfilter.nf_conntrack_buckets=16384 2>/dev/null; then
    echo 'net.netfilter.nf_conntrack_buckets=16384' >> /etc/sysctl.d/99-vps-autoscript.conf
fi

cat > /etc/security/limits.d/99-vps-autoscript.conf <<'EOF'
* soft nofile 65535
* hard nofile 65535
root soft nofile 65535
root hard nofile 65535
EOF
mkdir -p /etc/systemd/system.conf.d
cat > /etc/systemd/system.conf.d/99-vps-autoscript.conf <<'EOF'
[Manager]
DefaultLimitNOFILE=65535
EOF

# --- SSH accounts group, banner and OpenSSH --------------------------------
# Root login is left exactly as found. Tunnel users get /bin/false.
getent group vps-tunnel >/dev/null || groupadd vps-tunnel
grep -qx '/bin/false' /etc/shells || echo '/bin/false' >> /etc/shells
# Default premium connection banner, owned by manage.py so installer,
# menu and Telegram can never disagree. Tunnel apps render the server
# message as HTML (plain newlines collapse), so banner.txt is coloured
# HTML with <br> per line for Dropbear, and banner.plain.txt is the same
# text stripped for an admin terminal on port 22. OpenSSH's tunnel ports
# (2222/2223, DNSTT included) get the coloured HTML file by Match
# LocalPort below, because tunnel apps render it exactly as they do
# Dropbear's; a custom banner is the same file, and a disabled one is
# empty in both, so neither needs a special case. A rerun keeps a custom or disabled
# banner; only a missing file or an exact old default is upgraded.
python3 "$LIB_DIR/manage.py" banner ensure
chmod 644 "$STATE_DIR/banner.txt" "$STATE_DIR/banner.plain.txt"
# DNSTT lands on OpenSSH at 127.0.0.1:2223 (SSH-WS, any-payload and
# SSH-SSL stay on Dropbear 143). Dropbear ran with -w, no root at all,
# so the DNS tunnel must not become a root login route: root is denied
# only for loopback connections to 2223, and public root login is left
# exactly as found. "Match all" ends the block inside this drop-in, so
# nothing after it can be swallowed. Ubuntu's sshd-socket-generator
# once choked on Match LocalPort (LP #2076023, fixed in noble openssh
# 1:9.6p1-3ubuntu13.7); openssh-server is in the package list above so
# an old image is brought current before this file is written.
# OpenSSH 9.8+ turns PerSourcePenalties on by default and does
# not exempt loopback: every DNSTT user shares 127.0.0.1, so a few
# failed tunnel logins would refuse the tunnel for everyone. Exempt
# loopback only there -- older sshd does not know the keyword and
# would refuse to start -- and leave penalties on for the public
# ports. LoginGraceTime (120s), MaxStartups (10:30:100) and MaxSessions
# (10) keep their defaults: live DNSTT auth took 1-2s, and there is no
# evidence any of them is the limit.
SSHD_PENALTY_EXEMPT=""
# Keyed to the OpenSSH version, not the distro: PerSourcePenalties
# arrived in 9.8 (Ubuntu 26.04, Debian 13) and older sshd refuses the
# keyword outright.
SSHD_VERSION="$(ssh -V 2>&1 | sed -nE 's/.*OpenSSH_([0-9]+)\.([0-9]+).*/\1 \2/p')"
if [[ -n "$SSHD_VERSION" ]]; then
    read -r SSHD_MAJOR SSHD_MINOR <<<"$SSHD_VERSION"
    if (( SSHD_MAJOR > 9 || (SSHD_MAJOR == 9 && SSHD_MINOR >= 8) )); then
        SSHD_PENALTY_EXEMPT="PerSourcePenaltyExemptList 127.0.0.1/32,::1/128"
    fi
fi
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-vps-autoscript.conf <<EOF
Port 22
Port 2222
Port 2223
PasswordAuthentication yes
AllowTcpForwarding yes
ClientAliveInterval 60
ClientAliveCountMax 3
Banner $STATE_DIR/banner.plain.txt
$SSHD_PENALTY_EXEMPT
# One block per port: 22.04 sshd rejects a comma list here.
Match LocalPort 2222
    Banner $STATE_DIR/banner.txt
Match LocalPort 2223
    Banner $STATE_DIR/banner.txt
Match Address 127.0.0.1 LocalPort 2223
    PermitRootLogin no
Match all
EOF
# How the drop-in reaches sshd depends on the OpenSSH version.
# Include in sshd_config arrived in 8.2: Ubuntu 20.04 (8.2) may ship
# no sshd_config.d and no Include line, so add the Include at the
# top, where newer distros already have it. Debian 10's 7.9 rejects
# Include outright, so there the same block goes into sshd_config
# itself, between markers at the top (first value wins in sshd, and
# Port lines accumulate), replaced cleanly on every rerun and
# stripped again by uninstall.
if [[ -n "$SSHD_VERSION" ]] && (( SSHD_MAJOR < 8 || (SSHD_MAJOR == 8 && SSHD_MINOR < 2) )); then
    SSHD_MAIN_TMP="$(mktemp)"
    awk '/^# BEGIN vps-autoscript sshd$/{skip=1} !skip{print} /^# END vps-autoscript sshd$/{skip=0}' \
        /etc/ssh/sshd_config > "$SSHD_MAIN_TMP"
    { echo "# BEGIN vps-autoscript sshd"
      cat /etc/ssh/sshd_config.d/99-vps-autoscript.conf
      echo "# END vps-autoscript sshd"
      cat "$SSHD_MAIN_TMP"; } > /etc/ssh/sshd_config.new
    cat /etc/ssh/sshd_config.new > /etc/ssh/sshd_config
    rm -f "$SSHD_MAIN_TMP" /etc/ssh/sshd_config.new
elif ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
fi
sshd -t
# Ubuntu 24.04 and 26.04 socket-activate SSH, and it stays that way here.
# An earlier version switched it to the traditional service (disable and
# stop ssh.socket, enable ssh, stop ssh, kill the old listener, start
# ssh). On 11 Dec 2026 that sequence crashed systemd itself on a fresh
# 24.04 box -- PID 1 caught <ABRT> and froze execution, leaving every
# later systemctl call at "Transport endpoint is not connected" -- while
# the identical install an hour earlier was clean. PID 1 aborting is a
# systemd bug, not something an installer can retry its way out of, so
# the fix is to never make that sequence of unit changes at all.
# It is also unnecessary: both ship sshd-socket-generator, which reads
# the Port lines above on every daemon-reload and boot and gives them to
# ssh.socket. sshd still reads the rest of the drop-in (banner, password
# auth, forwarding) itself; only the listening sockets come from systemd.
# This is Ubuntu's own documented way to change SSH ports there.
# Existing sessions survive a socket restart (KillMode=process), and no
# daemon-reexec is added anywhere here: re-execing PID 1 has its own
# freeze bugs on 24.04, and needrestart is list-only in this install.
# 22.04, and boxes an older version of this script already switched,
# simply keep the traditional service.
wait_for_systemd_jobs() {
    # Let apt's unit work fully settle before touching SSH, so no reload
    # or restart here ever overlaps a unit that is still stopping.
    local i
    for i in $(seq 1 30); do
        [[ -z "$(systemctl list-jobs --no-legend 2>/dev/null)" ]] && return 0
        sleep 1
    done
    warn "systemd jobs still queued after 30s; continuing carefully"
}
ssh_ports_listening() {
    local port listening
    listening="$(ss -tln | awk '{print $4}')"
    for port in 22 2222 2223; do
        grep -E "[:.]${port}$" <<<"$listening" >/dev/null || return 1
    done
}
ssh_answers() {
    # A listening socket is not proof: in socket mode systemd holds the
    # ports even if sshd would die on start. Connect and require the SSH
    # protocol banner, which also activates ssh.service.
    python3 -c '
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", 22), timeout=5) as s:
        sys.exit(0 if s.recv(64).startswith(b"SSH-") else 1)
except OSError:
    sys.exit(1)
'
}
SSH_SOCKET=0
wait_for_systemd_jobs
if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    SSH_SOCKET=1
    log "SSH is socket-activated; keeping ssh.socket for 22/2222/2223"
    systemctl daemon-reload
    if ! systemctl restart ssh.socket; then
        systemctl start ssh.socket || true
        die "ssh.socket would not restart; your current session is untouched, see: journalctl -u ssh.socket"
    fi
else
    systemctl enable ssh >/dev/null 2>&1 || true
    systemctl restart ssh \
        || die "could not start SSH; see: journalctl -u ssh"
fi
SSH_OK=0
for _ in 1 2 3 4 5; do
    if ssh_ports_listening && ssh_answers; then SSH_OK=1; break; fi
    sleep 2
done
[[ $SSH_OK -eq 1 ]] \
    || die "SSH is not answering on 22/2222/2223 after the restart; your current session is untouched, see: journalctl -u ssh -u ssh.socket"
log "SSH answering on 22/2222/2223"

# --- Dropbear: distro package, not an old source build ---------------------
step "Configuring Dropbear on 109/143"
set_default() {  # file key value, whether or not the line exists yet
    local file="$1" key="$2" value="$3"
    if grep -q "^${key}=" "$file"; then
        sed -i "s|^${key}=.*|${key}=${value}|" "$file"
    else
        echo "${key}=${value}" >> "$file"
    fi
}
set_default /etc/default/dropbear NO_START 0
set_default /etc/default/dropbear DROPBEAR_PORT 109
# Tunnel daemon, not admin SSH: no root login at all (-w), few auth
# tries, keepalives so dead phone tunnels are reaped. Password auth
# and TCP forwarding stay on (no -s/-j/-k); accounts are /bin/false
# in vps-tunnel. OpenSSH on 22/2222/2223 keeps admin as found and
# takes DNSTT on loopback 2223, root denied on that route only.
set_default /etc/default/dropbear DROPBEAR_EXTRA_ARGS "\"-p 143 -w -T 5 -K 60 -b $STATE_DIR/banner.txt\""
# Per-channel receive window (phone upload; download is the client's
# window). Credit returns after a third is drained, so 256 KiB capped
# one channel near 9 Mbit/s at 150 ms; 512 KiB doubles it without the
# RAM risk of 1 MiB x 100 channels on a 1 GB box.
set_default /etc/default/dropbear DROPBEAR_RECEIVE_WINDOW 524288
for keytype in rsa ecdsa ed25519; do
    key="/etc/dropbear/dropbear_${keytype}_host_key"
    if [[ ! -s "$key" ]] && ! dropbearkey -t "$keytype" -f "$key"; then
        # Dropbear before 2020.79 (Debian 10, Ubuntu 20.04) has no
        # ed25519 host keys at all; rsa/ecdsa still serve every client.
        if [[ "$keytype" == "ed25519" ]]; then
            rm -f "$key"
            warn "this Dropbear is too old for ed25519 host keys; rsa/ecdsa only"
        else
            die "could not generate the Dropbear $keytype host key"
        fi
    fi
done
# Dropbear before Debian 12 ships no systemd unit, only an init
# script; systemd's generated unit cannot be enabled, so write the
# same unit Debian 12 packages (same /etc/default/dropbear inputs)
# where the distro has none. Identified by its marker comment so
# uninstall removes exactly this file.
if [[ ! -e /lib/systemd/system/dropbear.service \
        && ! -e /usr/lib/systemd/system/dropbear.service ]]; then
    cat > /etc/systemd/system/dropbear.service <<'EOF'
# vps-autoscript: distro Dropbear has no systemd unit on this OS
[Unit]
Description=Lightweight SSH server
Documentation=man:dropbear(8)
After=network.target

[Service]
Environment=DROPBEAR_PORT=22 DROPBEAR_RECEIVE_WINDOW=65536
EnvironmentFile=-/etc/default/dropbear
ExecStart=/usr/sbin/dropbear -EF -p "$DROPBEAR_PORT" -W "$DROPBEAR_RECEIVE_WINDOW" $DROPBEAR_EXTRA_ARGS
KillMode=process
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
fi
# Dropbear 2019.78 is the default; a version explicitly chosen
# in the menu (or a manual override already on the box) survives
# reruns/updates and is never overridden. Apply before the
# restart below; if the default cannot be built/verified, the
# system Latest is used so the install never breaks.
"$LIB_DIR/manage.py" dropbear-version apply --no-restart \
    || warn "Dropbear version choice could not be reapplied; the previous Dropbear was kept"
# A pre-systemd (sysv) Dropbear daemon can outlive updates and
# keep holding 109/143: the unit then fails to bind, verification
# fails and the update never completes. Stop the unit, kill any
# leftover dropbear listener still on 109/143 (only the listener;
# the restart can drop established Dropbear sessions, as any
# update restart does), clear the failed state, then start clean.
systemctl stop dropbear >/dev/null 2>&1 || true
for _db_sig in TERM KILL; do
    _db_pids="$(ss -tlnp '( sport = :109 or sport = :143 )' 2>/dev/null \
        | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true)"
    [[ -n "$_db_pids" ]] || break
    for _db_pid in $_db_pids; do
        if [[ "$(cat "/proc/$_db_pid/comm" 2>/dev/null)" == "dropbear" ]]; then
            kill -"$_db_sig" "$_db_pid" 2>/dev/null || true
        fi
    done
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        _db_listen="$(ss -tln '( sport = :109 or sport = :143 )' \
            2>/dev/null || true)"
        case "$_db_listen" in *LISTEN*) sleep 0.5 ;; *) break ;; esac
    done
done
systemctl reset-failed dropbear >/dev/null 2>&1 || true
systemctl enable --now dropbear
systemctl restart dropbear

# --- Xray: pinned official release, hash-verified, atomic swap. Done
# --- before TLS so the state file (which names the domain) already
# --- exists when the certbot deploy hook first runs; every Xray
# --- inbound is plain loopback or Shadowsocks, so none of them needs
# --- a certificate. The unit, user and paths below are the official
# --- installer's own layout, kept so existing boxes see no move. ----
step "Installing Xray $XRAY_VERSION (pinned)"
sha256_of() { sha256sum "$1" | awk '{print $1}'; }
# The service user and layout the official installer creates.
if ! id xray >/dev/null 2>&1; then
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers - <<'EOF'
u xray - "Xray" /var/empty
EOF
    else
        useradd --system --no-create-home --home-dir /var/empty \
            --shell /usr/sbin/nologin xray
    fi
fi
[[ "$(id -u xray)" -ne 0 && "$(id -g xray)" -ne 0 ]] \
    || die "the xray user and its primary group must be non-root"
install -d -m 755 -o xray -g xray /usr/local/share/xray
install -d -m 750 -o root -g xray /usr/local/etc/xray
if [[ ! -e /usr/local/etc/xray/config.json ]]; then
    printf '{}
' > /usr/local/etc/xray/config.json
    chown root:xray /usr/local/etc/xray/config.json
    chmod 640 /usr/local/etc/xray/config.json
fi
install -d -m 700 -o xray -g xray /var/log/xray
if [[ -x /usr/local/bin/xray \
        && "$(sha256_of /usr/local/bin/xray)" == "$XRAY_BIN_SHA256" \
        && -s /usr/local/share/xray/geoip.dat \
        && "$(sha256_of /usr/local/share/xray/geoip.dat)" == "$XRAY_GEOIP_SHA256" \
        && -s /usr/local/share/xray/geosite.dat \
        && "$(sha256_of /usr/local/share/xray/geosite.dat)" == "$XRAY_GEOSITE_SHA256" ]]; then
    log "Xray $XRAY_VERSION already present and hash-verified; not downloading it again"
else
    XRAY_TMP="$(mktemp -d)"
    if ! curl -fsSL --retry 3 "$XRAY_URL" -o "$XRAY_TMP/Xray-linux-64.zip"; then
        rm -rf "$XRAY_TMP"
        die "Xray $XRAY_VERSION download failed: $XRAY_URL -- check the network and rerun the same install command; the installed Xray was left unchanged"
    fi
    if [[ ! -s "$XRAY_TMP/Xray-linux-64.zip" \
            || "$(sha256_of "$XRAY_TMP/Xray-linux-64.zip")" != "$XRAY_ZIP_SHA256" ]]; then
        rm -rf "$XRAY_TMP"
        die "Xray $XRAY_VERSION hash mismatch against the pinned sha256; refusing it, the installed Xray was left unchanged"
    fi
    if ! unzip -q -o "$XRAY_TMP/Xray-linux-64.zip" \
            xray geoip.dat geosite.dat -d "$XRAY_TMP"; then
        rm -rf "$XRAY_TMP"
        die "Xray $XRAY_VERSION hash mismatch against the pinned sha256; refusing it, the installed Xray was left unchanged"
    fi
    if [[ "$(sha256_of "$XRAY_TMP/xray")" != "$XRAY_BIN_SHA256" \
            || "$(sha256_of "$XRAY_TMP/geoip.dat")" != "$XRAY_GEOIP_SHA256" \
            || "$(sha256_of "$XRAY_TMP/geosite.dat")" != "$XRAY_GEOSITE_SHA256" ]]; then
        rm -rf "$XRAY_TMP"
        die "Xray $XRAY_VERSION hash mismatch against the pinned sha256; refusing it, the installed Xray was left unchanged"
    fi
    chmod 755 "$XRAY_TMP/xray"
    # The candidate must run and report the pinned version before it
    # replaces anything live.
    XRAY_CANDIDATE_VERSION="$("$XRAY_TMP/xray" version | awk 'NR == 1')"
    case "$XRAY_CANDIDATE_VERSION" in
        "Xray ${XRAY_VERSION#v} "*) ;;
        *) rm -rf "$XRAY_TMP"
        die "Xray $XRAY_VERSION hash mismatch against the pinned sha256; refusing it, the installed Xray was left unchanged"
            ;;
    esac
    # Rename, never truncate in place: a rerun may be replacing the
    # binary a running daemon is executing. Temp files sit in the
    # destination directories so each rename is atomic.
    XRAY_BIN_TMP="$(mktemp /usr/local/bin/.xray.XXXXXX)"
    cp "$XRAY_TMP/xray" "$XRAY_BIN_TMP"
    chmod 755 "$XRAY_BIN_TMP"
    mv "$XRAY_BIN_TMP" /usr/local/bin/xray
    for geo in geoip.dat geosite.dat; do
        GEO_TMP="$(mktemp "/usr/local/share/xray/.$geo.XXXXXX")"
        cp "$XRAY_TMP/$geo" "$GEO_TMP"
        chown xray:xray "$GEO_TMP"
        chmod 644 "$GEO_TMP"
        mv "$GEO_TMP" "/usr/local/share/xray/$geo"
    done
    rm -rf "$XRAY_TMP"
fi
[[ -x /usr/local/bin/xray ]] || die "Xray binary missing after pinned install"
/usr/local/bin/xray version | awk 'NR == 1'  # not head: pipefail+SIGPIPE
# The official installer's units, rewritten every run exactly as it
# rewrote them, drop-ins included, so a stale confdir drop-in from
# some other install cannot point the service at another config.
install -d -m 755 /etc/systemd/system/xray.service.d
install -d -m 755 /etc/systemd/system/xray@.service.d
cat > /etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=Xray Service
Documentation=https://xtls.github.io/
After=network.target nss-lookup.target

[Service]
User=xray
Group=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
UMask=0077
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000
RuntimeDirectory=xray
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/xray@.service <<'EOF'
[Unit]
Description=Xray Service
Documentation=https://xtls.github.io/
After=network.target nss-lookup.target

[Service]
User=xray
Group=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
UMask=0077
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/%i.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000
RuntimeDirectory=xray-%i
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/xray.service /etc/systemd/system/xray@.service
for dropin in /etc/systemd/system/xray.service.d/10-donot_touch_single_conf.conf \
        /etc/systemd/system/xray@.service.d/10-donot_touch_single_conf.conf; do
    case "$dropin" in
        *xray@*) conf=/usr/local/etc/xray/%i.json ;;
        *) conf=/usr/local/etc/xray/config.json ;;
    esac
    printf '[Service]
ExecStart=
ExecStart=/usr/local/bin/xray run -config %s
' \
        "$conf" > "$dropin"
    chmod 644 "$dropin"
done
rm -f /etc/systemd/system/xray.service.d/10-donot_touch_multi_conf.conf \
    /etc/systemd/system/xray@.service.d/10-donot_touch_multi_conf.conf
systemctl daemon-reload

# The access log the limit enforcer reads lives here, so the directory
# must be writable by whoever the xray unit actually runs as.
XRAY_USER="$(systemctl show xray -p User --value 2>/dev/null || true)"
[[ -n "$XRAY_USER" ]] || XRAY_USER="nobody"
id "$XRAY_USER" >/dev/null 2>&1 || XRAY_USER="nobody"
install -d -m 750 -o "$XRAY_USER" -g root /var/log/vps-autoscript
# Root-run "xray -test" would otherwise create this root-owned and the
# service user could not open it (proven on a fresh VPS).
touch /var/log/vps-autoscript/xray-access.log
chown "$XRAY_USER:root" /var/log/vps-autoscript/xray-access.log
chmod 640 /var/log/vps-autoscript/xray-access.log

if [[ -s "$STATE_DIR/state.json" ]]; then
    log "Existing state found; keeping accounts, updating domain"
    DOMAIN="$DOMAIN" python3 - <<'PY'
import json, os
path = "/etc/vps-autoscript/state.json"
with open(path, encoding="utf-8") as fh:
    state = json.load(fh)
state["domain"] = os.environ["DOMAIN"]
with open(path, "w", encoding="utf-8") as fh:
    json.dump(state, fh, indent=2)
PY
    chmod 600 "$STATE_DIR/state.json"
    "$LIB_DIR/manage.py" render --no-restart
else
    "$LIB_DIR/manage.py" init "$DOMAIN"
fi
systemctl enable --now xray
systemctl restart xray
sleep 2  # Type=simple: restart succeeds even if xray exits immediately
systemctl is-active --quiet xray || die "xray died on start; see: journalctl -u xray"

# --- Stable TLS files and the refresh script certbot calls on renewal ----
# HAProxy and nginx masters start as root and read keys before dropping
# privileges, but HAProxy reloads and stunnel restarts are not the place
# to rely on that alone: keys are 0640 root:ssl-cert and the daemons that
# need them are in ssl-cert, never world-readable.
for tls_user in haproxy stunnel4; do
    id "$tls_user" >/dev/null 2>&1 && usermod -aG ssl-cert "$tls_user"
done
cat > "$LIB_DIR/tls-refresh.sh" <<'EOF'
#!/usr/bin/env bash
# Rebuild the stable TLS files from the certbot lineage and reload the
# daemons that serve them. Used by the installer and as certbot's deploy
# hook, so a renewal can never leave HAProxy holding an expired bundle.
set -Eeuo pipefail
STATE_DIR="/etc/vps-autoscript"
TLS_DIR="$STATE_DIR/tls"
DOMAIN="${1:-}"
if [ -z "$DOMAIN" ]; then
    DOMAIN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["domain"])' "$STATE_DIR/state.json")"
fi
SRC="/etc/letsencrypt/live/$DOMAIN"
[ -s "$SRC/fullchain.pem" ] || { echo "missing $SRC/fullchain.pem" >&2; exit 1; }
[ -s "$SRC/privkey.pem" ] || { echo "missing $SRC/privkey.pem" >&2; exit 1; }
install -d -m 750 -o root -g ssl-cert "$TLS_DIR"
install -m 644 -o root -g ssl-cert "$SRC/fullchain.pem" "$TLS_DIR/fullchain.pem"
install -m 640 -o root -g ssl-cert "$SRC/privkey.pem" "$TLS_DIR/privkey.pem"
TMP="$(mktemp "$TLS_DIR/.haproxy.pem.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
cat "$TLS_DIR/fullchain.pem" "$TLS_DIR/privkey.pem" > "$TMP"
chown root:ssl-cert "$TMP"
chmod 640 "$TMP"
[ -s "$TMP" ] || { echo "HAProxy TLS bundle came out empty" >&2; exit 1; }
mv "$TMP" "$TLS_DIR/haproxy.pem"
trap - EXIT
if systemctl is-active --quiet haproxy; then systemctl reload haproxy; fi
if systemctl is-active --quiet nginx; then systemctl reload nginx; fi
# stunnel reads its certificate only at startup.
if systemctl is-active --quiet vps-autoscript-stunnel; then
    systemctl restart vps-autoscript-stunnel
fi
# Hysteria2 is deliberately not restarted here: it re-reads the
# certificate files on each handshake, so a renewal reaches it by
# itself and no live Hysteria2 connection has to drop for one.
EOF
chmod 755 "$LIB_DIR/tls-refresh.sh"
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/vps-autoscript.sh <<EOF
#!/bin/sh
exec $LIB_DIR/tls-refresh.sh
EOF
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/vps-autoscript.sh

# --- nginx: loopback backends always, gRPC TLS front once a certificate
# --- exists ---------------------------------------------------------------
# The three gRPC locations, once, for both gRPC servers (2053 TLS and
# the loopback h2c server behind HAProxy), so they cannot drift. The
# argument is the nginx variable holding the real client address:
# $remote_addr on 2053, $proxy_protocol_addr behind HAProxy's PROXY v2.
# grpc_set_header overwrites any client-supplied X-Forwarded-For /
# X-Real-IP, which is what makes Xray trusting X-Forwarded-For
# (sockopt.trustedXForwardedFor in manage.py) safe from the internet:
# the inbounds are loopback-only and only nginx can write the header.
nginx_grpc_locations() {
    local real_ip="$1"
    cat <<EOF
    location /vmess-grpc {
        grpc_pass grpc://127.0.0.1:10005;
        grpc_buffer_size 64k;
        grpc_read_timeout 86400s;
        grpc_send_timeout 86400s;
        grpc_set_header X-Forwarded-For $real_ip;
        grpc_set_header X-Real-IP $real_ip;
    }
    location /vless-grpc {
        grpc_pass grpc://127.0.0.1:10006;
        grpc_buffer_size 64k;
        grpc_read_timeout 86400s;
        grpc_send_timeout 86400s;
        grpc_set_header X-Forwarded-For $real_ip;
        grpc_set_header X-Real-IP $real_ip;
    }
    location /trojan-grpc {
        grpc_pass grpc://127.0.0.1:10007;
        grpc_buffer_size 64k;
        grpc_read_timeout 86400s;
        grpc_send_timeout 86400s;
        grpc_set_header X-Forwarded-For $real_ip;
        grpc_set_header X-Real-IP $real_ip;
    }
EOF
}

write_nginx_config() {
    # nginx 1.25.1+ deprecates "listen ... http2" for "http2 on";
    # older nginx (Debian 10-12, Ubuntu 20.04-24.04) does not know the
    # new directive. Keyed to the nginx version, not the distro.
    local grpc_listen='listen 2053 ssl http2;'
    local h2c_listen='listen 127.0.0.1:10008 http2 proxy_protocol;'
    local nginx_version nginx_major nginx_minor nginx_patch
    nginx_version="$(nginx -v 2>&1 | sed -nE 's#.*nginx/([0-9]+)\.([0-9]+)\.([0-9]+).*#\1 \2 \3#p')"
    if [[ -n "$nginx_version" ]]; then
        read -r nginx_major nginx_minor nginx_patch <<<"$nginx_version"
        if (( nginx_major > 1 || nginx_minor > 25 \
                || (nginx_minor == 25 && nginx_patch >= 1) )); then
            grpc_listen=$'listen 2053 ssl;\n    http2 on;'
            h2c_listen=$'listen 127.0.0.1:10008 proxy_protocol;\n    http2 on;'
        fi
    fi
    mkdir -p /var/www/html
    if [[ ! -s /var/www/html/index.html ]]; then
        printf '<!doctype html><title>%s</title><p>OK</p>\n' "$DOMAIN" > /var/www/html/index.html
    fi
    cat > /etc/nginx/sites-available/vps-autoscript <<EOF
# vps-autoscript: HAProxy is the public front; this server is loopback
# only, for the ACME webroot, the plain site and client downloads.
server {
    listen 127.0.0.1:10080 default_server;
    server_name $DOMAIN _;
    root /var/www/html;

    location /.well-known/acme-challenge/ { try_files \$uri =404; }
    location / { try_files \$uri \$uri/ =404; }

    # Unguessable token path. A generated index.html (not autoindex)
    # makes the directory URL on account cards list the profiles;
    # without it nginx answers 403 even though the files exist.
    location /clients-$DOWNLOAD_TOKEN/ {
        alias $STATE_DIR/clients/;
        index index.html;
        autoindex off;
        add_header Cache-Control "no-store";
    }
}
EOF
    # gRPC behind HAProxy: 443 (TLS already terminated there) and 80
    # (clear h2c). HAProxy recognised the HTTP/2 preface and sends
    # PROXY v2, so $proxy_protocol_addr is the real client. No
    # certificate is needed, so this is emitted always -- the HAProxy
    # backend exists even in pre-cert http mode, and ACME is untouched.
    # Same 512k per-stream window as 2053 (measured there; see below).
    {
        cat <<EOF

# Xray gRPC behind HAProxy (443 TLS / 80 plain): loopback h2c only.
server {
    $h2c_listen
    server_name $DOMAIN;

    tcp_nodelay on;
    http2_body_preread_size 512k;

    root /var/www/html;
    client_max_body_size 0;
    location / { return 404; }

EOF
        nginx_grpc_locations '$proxy_protocol_addr'
        printf '}\n'
    } >> /etc/nginx/sites-available/vps-autoscript
    if [[ -s "$TLS_DIR/fullchain.pem" && -s "$TLS_DIR/privkey.pem" ]]; then
        {
        cat <<EOF

# Xray gRPC inbounds are plain loopback; TLS and HTTP/2 end here.
server {
    $grpc_listen
    server_name $DOMAIN;

    ssl_certificate $TLS_DIR/fullchain.pem;
    ssl_certificate_key $TLS_DIR/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    # tcp_nodelay already defaults on in nginx; written out so nobody
    # has to wonder. ssl_buffer_size 4k is nginx's own smaller-record
    # suggestion for time to first byte (the trade is slightly more
    # record overhead on bulk), grpc_buffer_size 64k below is fewer
    # reads and syscalls on one vCPU -- a read returns what is there,
    # it never waits to fill -- and a shared session cache, which
    # Ubuntu ships none of here, lets a reconnecting phone skip a full
    # TLS 1.2 handshake. Plain directives, valid on 1.18 to 1.28.
    # http2_body_preread_size is the one that was costing real speed:
    # despite the name it is also the HTTP/2 per-stream receive window
    # nginx advertises, and its 64k default caps a single gRPC upload
    # at about 3.3 Mbit/s at 150 ms (measured with real Xray through
    # this nginx shape: 3.32 at the default, 24.4 at 512k, download
    # unchanged either way -- that window is the phone client's).
    # grpc_buffer_size below never moved it. 512k, not 1m or 2m: the
    # buffer is per stream with a body, 128 streams a connection by
    # default, so 512k bounds a hostile connection at 64 MiB of
    # window on a 1 GB box and still puts one upload above most phone
    # uplinks. A server-context directive since long before 1.18; the
    # 26.04 gate above is only the listen form 1.25 deprecated.
    tcp_nodelay on;
    ssl_buffer_size 4k;
    ssl_session_cache shared:vps_grpc:5m;
    ssl_session_timeout 4h;
    http2_body_preread_size 512k;

    root /var/www/html;
    client_max_body_size 0;
    location / { return 404; }

EOF
        nginx_grpc_locations '$remote_addr'
        printf '}\n'
        } >> /etc/nginx/sites-available/vps-autoscript
    fi
    chmod 640 /etc/nginx/sites-available/vps-autoscript
    ln -sf /etc/nginx/sites-available/vps-autoscript /etc/nginx/sites-enabled/vps-autoscript
    rm -f /etc/nginx/sites-enabled/default
    nginx -t
}

# --- HAProxy: the public HTTP/TLS front, in TCP mode ----------------------
# HTTP mode was the bug this replaces. It parsed injector payloads as
# HTTP and answered each pipelined block in turn (200 from nginx, then
# 405, then 400 -- since 2.4 HAProxy also rejects a bare
# "Upgrade: websocket" with no Sec-WebSocket-Key, and no option turns
# that off), so a DarkTunnel / HTTP Injector payload with any other
# path, host or method, or more than one block, could never reach SSH.
#
# TCP mode parses nothing. Inspection ends as soon as the first line is
# complete -- no added latency for Xray, whose request line arrives at
# once, and a request line split across packets is still waited for --
# or after 5s for a client that says nothing. The reserved paths are
# then recognised from that first line alone, with a path boundary so
# /vlessXYZ is a payload and not Xray (a query string is fine:
# /vless?ed=2048), and routed exactly as before, PROXY protocol v2 and
# all, so Xray and the WebSocket proxies still see the real client
# address that IP limits are counted from. ACME and the client
# downloads go to nginx; the download pattern is generic on purpose,
# because this config is 0644 and the token must never be written into
# it (nginx, whose site is 0640, is the only thing that knows it, and a
# wrong token is its 404). Everything else -- any method, path, host,
# version, headers or number of blocks, CONNECT, a bare SSH banner, or
# silence -- is the SSH payload proxy's, never the web site. The one
# exception, on 80 and 443 only: a first line that is exactly the
# HTTP/2 client preface ("PRI * HTTP/2.0") is gRPC, not SSH. Routing
# is by those decrypted bytes, never by ALPN, so a payload app that
# negotiates h2 and then writes an HTTP/1.1 payload still reaches SSH,
# and a gRPC client that negotiates http/1.1 or nothing still reaches
# gRPC. The preface's first newline is byte 16, so the accept rule
# below already fires on it: no new delay for any connection.
#
# req.payload(0,0), not a length: a length longer than what has
# arrived extracts nothing at all, which was tested the slow way.
# Case-sensitive, like the paths themselves. What TCP mode gives up:
# HAProxy no longer adds X-Real-IP / X-Forwarded-For, so nginx's own
# log shows loopback for ACME and downloads (HAProxy's tcp log has the
# real client), and there is no HTTP keep-alive to manage -- nginx
# still speaks it end to end on the two paths that reach it.
haproxy_routes() {
    cat <<'EOF'
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.payload(0,0) -m reg \n }
    acl p_ssh_ws  req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/ssh-ws([/?]|[[:space:]]|$)
    acl p_ovpn_ws req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/ovpn-ws([/?]|[[:space:]]|$)
    acl p_vmess   req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/vmess([/?]|[[:space:]]|$)
    acl p_vless   req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/vless([/?]|[[:space:]]|$)
    acl p_trojan  req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/trojan([/?]|[[:space:]]|$)
    acl p_ss      req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/ss([/?]|[[:space:]]|$)
    acl p_web     req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/(clients-[A-Za-z0-9_-]+/|\.well-known/acme-challenge/)
    # HTTP/2 client preface, first line only: "PRI * HTTP/2.0\r\n".
    # 16 bytes, not the full 24: inspection ends at that first \n, so a
    # preface split across packets may have nothing after it yet.
    # Binary, not regex: SETTINGS frames with NULs may follow in the
    # same packet. Shorter openings extract nothing and never match.
    acl p_h2      req.payload(0,16) -m bin 505249202a20485454502f322e300d0a
    # /ssh-ws before /ss, reserved paths before the payload proxy.
    use_backend ssh_ws  if p_ssh_ws
    use_backend ovpn_ws if p_ovpn_ws
    use_backend vmess   if p_vmess
    use_backend vless   if p_vless
    use_backend trojan  if p_trojan
    use_backend ss      if p_ss
    use_backend web     if p_web
    # Last, before the payload default: the preface's second token is
    # "*", so no reserved-path ACL can match it, and WS/ACME/download
    # connections never even evaluate this rule. 443 and 80 only.
    use_backend grpc_h2c if p_h2 { dst_port 80 443 }
    default_backend ssh_payload
EOF
}

# No Nagle knob is written here because HAProxy 2.4 has none: there is
# no nodelay keyword in defaults, bind or server (a config carrying one
# fails haproxy -c), and none is needed -- in pure TCP mode HAProxy
# already disables Nagle itself. option http-no-delay is HTTP-body only
# and tcp-smart-accept would fight the inspect-delay above, so neither
# belongs in this config either.
write_haproxy_config() {
    local mode="$1"   # http (before a certificate exists) or full
    {
        cat <<'EOF'
# vps-autoscript HAProxy front. Regenerated by install.sh.
global
    log /dev/log local0
    log /dev/log local1 notice
    user haproxy
    group haproxy
    maxconn 8192
    tune.bufsize 32768
    # Session resumption stays on (no no-tls-tickets): tunnel apps
    # reconnect constantly, and a resumed TLS 1.2 handshake is a round
    # trip and a certificate verify saved on a far phone. Ticket keys
    # are this process's own and die with it.
    ssl-default-bind-options ssl-min-ver TLSv1.2
    tune.ssl.lifetime 3600

defaults
    log global
    mode tcp
    option tcplog
    option dontlognull
    option tcpka
    retries 3
    timeout connect 10s
    timeout queue 1m
    timeout client 86400s
    timeout server 86400s

frontend http_in
    bind :80
    bind :8080
    bind :8880
EOF
        haproxy_routes
        if [[ "$mode" == "full" ]]; then
            cat <<EOF

frontend https_in
    # http/1.1 first on purpose: ALPN is server preference, so
    # clients offering both (browsers, downloads, payload apps) keep
    # http/1.1 exactly as before; only h2-only gRPC clients negotiate
    # h2. Routing is by preface bytes, never ALPN.
    bind :443 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1,h2
    bind :8443 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1
    bind :2096 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1
    bind :2087 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1
EOF
            haproxy_routes
        fi
        cat <<'EOF'

backend vmess
    server xray 127.0.0.1:10001 send-proxy-v2

backend vless
    server xray 127.0.0.1:10002 send-proxy-v2

backend trojan
    server xray 127.0.0.1:10003 send-proxy-v2

backend ss
    server xray 127.0.0.1:10004 send-proxy-v2

backend ssh_ws
    server ws 127.0.0.1:10015 send-proxy-v2

backend ovpn_ws
    server ws 127.0.0.1:10012 send-proxy-v2

backend web
    server nginx 127.0.0.1:10080

backend grpc_h2c
    server nginx 127.0.0.1:10008 send-proxy-v2

backend ssh_payload
    server payload 127.0.0.1:10016 send-proxy-v2
EOF
    } > /etc/haproxy/haproxy.cfg
    chmod 644 /etc/haproxy/haproxy.cfg
    haproxy -c -f /etc/haproxy/haproxy.cfg
}

# maxconn 8192 needs the file descriptors to go with it, whatever the
# manager default on this box happens to be.
mkdir -p /etc/systemd/system/haproxy.service.d
cat > /etc/systemd/system/haproxy.service.d/99-vps-autoscript.conf <<'EOF'
[Service]
LimitNOFILE=65535
EOF
systemctl daemon-reload

# --- TLS: nginx backend and HAProxy HTTP first, so webroot issuance and
# --- every later renewal work through the real front door, then the full
# --- configuration. ECDSA P-384, and the result is checked before any
# --- daemon is pointed at it. ---------------------------------------------
step "Starting nginx backend and HAProxy HTTP front for ACME"
write_nginx_config
systemctl enable --now nginx
systemctl reload nginx
write_haproxy_config http
systemctl enable --now haproxy
systemctl restart haproxy

step "Requesting TLS certificate for $DOMAIN"
CERTBOT_ARGS=(certonly --webroot -w /var/www/html -d "$DOMAIN"
              --non-interactive --agree-tos --keep-until-expiring)
# --key-type arrived in certbot 1.10; Debian 10 (0.31) and Ubuntu
# 20.04 (0.40) reject it, so there the certificate is RSA.
if certbot --help all 2>/dev/null | grep -- '--key-type' >/dev/null; then
    CERTBOT_ARGS+=(--key-type ecdsa --elliptic-curve secp384r1)
else
    warn "this certbot is too old for ECDSA certificates; issuing RSA instead (same TLS, a slightly bigger handshake)"
fi
if [[ -n "$EMAIL" ]]; then
    CERTBOT_ARGS+=(--email "$EMAIL")
else
    CERTBOT_ARGS+=(--register-unsafely-without-email)
fi
# Certbot's own output is shown and logged as before, and kept just long
# enough to name the common failure plainly. Rebuilding a VPS a few times
# with the same domain hits Let's Encrypt's duplicate-certificate limit
# (5 for the same name in 7 days); without this, the operator who missed
# two lines of Certbot output opens the menu, sees every TLS service red,
# and reasonably concludes the script is broken. It is not finished, which
# is a different thing, and a rerun is the whole fix.
CERTBOT_OUT="$(mktemp)"
if ! certbot "${CERTBOT_ARGS[@]}" 2>&1 | tee "$CERTBOT_OUT"; then
    if grep -qiE 'too many (certificates|failed|new orders|accounts)|rate.?limit' "$CERTBOT_OUT"; then
        CERTBOT_RETRY="$(sed -nE 's/.*retry after ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC).*/\1/p' "$CERTBOT_OUT" | awk 'NR == 1')"
        rm -f "$CERTBOT_OUT"
        die "Let's Encrypt rate limit for $DOMAIN${CERTBOT_RETRY:+; retry after $CERTBOT_RETRY}.
This is not a broken install: Let's Encrypt will not issue another
certificate for this domain yet (its message above says which limit;
rebuilding a VPS repeatedly with the same domain is the usual cause).
The install stopped before the TLS services, so the menu will show them
red or amber until it finishes. Rerun the same install command after the
retry time -- packages, accounts and state are kept, so it picks up where
it left off -- or use a different subdomain pointed at this server.
Retrying before then will not help."
    fi
    rm -f "$CERTBOT_OUT"
    die "certbot failed for $DOMAIN; its message is above.
Check the domain's A record is this server and port 80 is reachable from
the internet, then rerun the same install command: packages, accounts and
state are kept. Nothing after the TLS stage has run yet, so the menu will
show those services red or amber until the install finishes."
fi
rm -f "$CERTBOT_OUT"
[[ -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" && -s "/etc/letsencrypt/live/$DOMAIN/privkey.pem" ]] \
    || die "certbot finished but the certificate or its key is missing/empty; stopping here"
"$LIB_DIR/tls-refresh.sh" "$DOMAIN"
for tls_file in fullchain.pem privkey.pem haproxy.pem; do
    [[ -s "$TLS_DIR/$tls_file" ]] || die "$TLS_DIR/$tls_file missing/empty after tls-refresh"
done
openssl x509 -in "$TLS_DIR/fullchain.pem" -noout -subject -enddate

step "Switching HAProxy and nginx to the full TLS configuration"
write_nginx_config
systemctl reload nginx
write_haproxy_config full
systemctl reload haproxy

# --- SSH over SSL: Ubuntu's stunnel4 binary under our own unit. The
# --- legacy stunnel4 init script is left disabled and the package's
# --- per-config template is not used, so exactly one thing owns these
# --- ports and the manager knows its name. foreground=yes because the
# --- unit is Type=simple. --------------------------------------------------
step "Configuring stunnel SSH-SSL on 445/777"
systemctl disable stunnel4.service >/dev/null 2>&1 || true
mkdir -p /etc/stunnel
cat > /etc/stunnel/vps-autoscript.conf <<EOF
foreground = yes
pid =
setuid = stunnel4
setgid = stunnel4
cert = $TLS_DIR/fullchain.pem
key = $TLS_DIR/privkey.pem
sslVersionMin = TLSv1.2
socket = a:SO_REUSEADDR=1
socket = l:TCP_NODELAY=1
socket = r:TCP_NODELAY=1

[ssh-ssl-445]
accept = 445
connect = 127.0.0.1:109

[ssh-ssl-777]
accept = 777
connect = 127.0.0.1:109
EOF
cat > /etc/systemd/system/vps-autoscript-stunnel.service <<'EOF'
[Unit]
Description=SSH over SSL (vps-autoscript stunnel)
After=network.target dropbear.service openvpn-server@server-tcp.service
Wants=dropbear.service openvpn-server@server-tcp.service

[Service]
Type=simple
ExecStart=/usr/bin/stunnel4 /etc/stunnel/vps-autoscript.conf
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# --- WebSocket proxies: one program, two units -----------------------------
write_ws_unit() {
    local unit="$1" what="$2" port="$3" upstream="$4" after="$5"
    cat > "/etc/systemd/system/${unit}.service" <<EOF
[Unit]
Description=$what over WebSocket proxy (vps-autoscript)
After=network.target $after
Wants=$after

[Service]
Environment=WS_LISTEN_HOST=127.0.0.1
Environment=WS_LISTEN_PORT=$port
Environment=WS_UPSTREAM_HOST=127.0.0.1
Environment=WS_UPSTREAM_PORT=$upstream
ExecStart=/usr/bin/python3 $LIB_DIR/ssh_ws_proxy.py
Restart=on-failure
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
}
write_ws_unit ssh-ws SSH 10015 143 dropbear.service
write_ws_unit ovpn-ws OpenVPN 10012 1194 openvpn-server@server-tcp.service

# --- Payload proxy: every non-reserved payload HAProxy sees ----------------
# Loopback only, fixed upstreams (Dropbear 143, OpenVPN TCP 1194),
# DynamicUser like the WebSocket proxies. It absorbs however many
# header blocks the app sent, answers one 101 to waiting apps
# (silent if the protocol already started), then routes by the
# first protocol bytes: SSH banner to Dropbear, OpenVPN packet to
# OpenVPN; see ssh_payload_proxy.py.
cat > /etc/systemd/system/vps-autoscript-ssh-payload.service <<EOF
[Unit]
Description=Any-payload SSH/OpenVPN injector proxy (vps-autoscript)
After=network.target dropbear.service openvpn-server@server-tcp.service
Wants=dropbear.service openvpn-server@server-tcp.service

[Service]
Environment=PAYLOAD_LISTEN_HOST=127.0.0.1
Environment=PAYLOAD_LISTEN_PORT=10016
Environment=PAYLOAD_UPSTREAM_HOST=127.0.0.1
Environment=PAYLOAD_UPSTREAM_PORT=143
Environment=PAYLOAD_OPENVPN_HOST=127.0.0.1
Environment=PAYLOAD_OPENVPN_PORT=1194
ExecStart=/usr/bin/python3 $LIB_DIR/ssh_payload_proxy.py
Restart=on-failure
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# --- UDP gateway (7100/7200/7300) ------------------------------------------
# Ubuntu has no badvpn package, and the usual alternative in these
# scripts is an unlabelled binary pulled from somebody's GitHub. This is
# an original implementation of the same wire protocol tunnel apps
# speak (2-byte little-endian length, flags, little-endian connection
# id, address in network order, payload), so clients need no changes.
# Loopback only: it is reachable through an authenticated SSH tunnel,
# and it refuses private destinations so it cannot be used to poke at
# services on this box.
step "Installing the UDP gateway on 127.0.0.1:7100/7200/7300"
cat > "$LIB_DIR/udpgw.py" <<'PYEOF'
#!/usr/bin/env python3
"""UDP gateway for vps-autoscript: UDP datagrams over one TCP stream.

Original code, standard library only, wire-compatible with the
badvpn-udpgw protocol tunnel clients already speak:

  uint16le length of everything after it
  uint8    flags (1 keepalive, 2 rebind, 4 DNS, 8 IPv6)
  uint16le connection id
  address  4 or 16 bytes of IP plus a big-endian port (data only)
  payload  the UDP datagram

Usage: udpgw.py <port>   (always bound to 127.0.0.1)
"""
import ipaddress
import socket
import struct
import sys
import threading
from collections import OrderedDict

KEEPALIVE, REBIND, DNS, IPV6 = 0x01, 0x02, 0x04, 0x08
DNS_V4 = ("1.1.1.1", 53)
DNS_V6 = ("2606:4700:4700::1111", 53)
MAX_CONNECTIONS = 256          # UDP flows per TCP client
MAX_MESSAGE = 65535


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("client closed")
        data += chunk
    return data


def message(flags, conid, host, port, payload):
    if ":" in host:
        address = socket.inet_pton(socket.AF_INET6, host)
        flags |= IPV6
    else:
        address = socket.inet_aton(host)
    body = (struct.pack("<BH", flags, conid) + address
            + struct.pack("!H", port) + payload)
    return struct.pack("<H", len(body)) + body


class Flow:
    """One UDP socket for one connection id, with its reply thread."""

    def __init__(self, client, send_lock, conid, family):
        self.client = client
        self.send_lock = send_lock
        self.conid = conid
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        # A timeout, because close() does not wake a thread blocked in
        # recvfrom: live, one phone left 695 threads and 694 leaked UDP
        # sockets here. The reply thread rechecks closed and exits.
        self.sock.settimeout(5)
        self.requested = None      # (host, port) the client asked for
        self.transparent_dns = False
        self.closed = False
        threading.Thread(target=self._replies, daemon=True).start()

    def _replies(self):
        while not self.closed:
            try:
                payload, sender = self.sock.recvfrom(65535)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            # A DNS query redirected to our resolver must look as if the
            # address the client named answered it.
            host, port = (self.requested if self.transparent_dns
                          and self.requested else (sender[0], sender[1]))
            try:
                with self.send_lock:
                    self.client.sendall(
                        message(0, self.conid, host, port, payload))
            except OSError:
                return

    def close(self):
        self.closed = True
        self.sock.close()


def handle(client):
    flows = OrderedDict()
    send_lock = threading.Lock()
    try:
        # Datagrams over one TCP stream: Nagle would hold a small DNS
        # reply behind an unacknowledged segment for no gain.
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        client.settimeout(300)
        while True:
            length = struct.unpack("<H", read_exact(client, 2))[0]
            if length < 3 or length > MAX_MESSAGE:
                return
            body = read_exact(client, length)
            flags, conid = struct.unpack("<BH", body[:3])
            if flags & KEEPALIVE:
                continue
            ipv6 = bool(flags & IPV6)
            addr_len = 16 if ipv6 else 4
            if len(body) < 3 + addr_len + 2:
                return
            raw = body[3:3 + addr_len]
            host = (socket.inet_ntop(socket.AF_INET6, raw) if ipv6
                    else socket.inet_ntoa(raw))
            port = struct.unpack("!H", body[3 + addr_len:5 + addr_len])[0]
            payload = body[5 + addr_len:]
            if flags & REBIND and conid in flows:
                flows.pop(conid).close()
            destination = (DNS_V6 if ipv6 else DNS_V4) if flags & DNS \
                else (host, port)
            if not ipaddress.ip_address(destination[0]).is_global:
                continue           # never relay into this box or its LAN
            flow = flows.get(conid)
            if flow is None:
                if len(flows) >= MAX_CONNECTIONS:
                    flows.popitem(last=False)[1].close()
                flow = Flow(client, send_lock, conid,
                            socket.AF_INET6 if ipv6 else socket.AF_INET)
                flows[conid] = flow
            flows.move_to_end(conid)
            flow.requested = (host, port)
            flow.transparent_dns = bool(flags & DNS)
            try:
                flow.sock.sendto(payload, destination)
            except OSError:
                continue
    except (ConnectionError, OSError, ValueError, struct.error):
        pass
    finally:
        for flow in flows.values():
            flow.close()
        client.close()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 7300
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(128)
    print(f"udpgw listening on 127.0.0.1:{port}", flush=True)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
PYEOF
chmod 755 "$LIB_DIR/udpgw.py"
python3 -m py_compile "$LIB_DIR/udpgw.py"
cat > /etc/systemd/system/vps-autoscript-udpgw@.service <<EOF
[Unit]
Description=UDP gateway on 127.0.0.1:%i (vps-autoscript)
After=network.target

[Service]
ExecStart=/usr/bin/python3 $LIB_DIR/udpgw.py %i
Restart=on-failure
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# --- OpenVPN: PKI generated locally, PAM username/password auth -----------
step "Setting up OpenVPN TCP/UDP 1194 with a local PKI"
if [[ ! -s "$STATE_DIR/pki/pki/ca.crt" || ! -s "$STATE_DIR/pki/pki/issued/server.crt" \
        || ! -s "$STATE_DIR/pki/pki/private/server.key" || ! -s "$STATE_DIR/pki/ta.key" ]]; then
    rm -rf "$STATE_DIR/pki"
    make-cadir "$STATE_DIR/pki"
    (
        cd "$STATE_DIR/pki"
        export EASYRSA_BATCH=1
        ./easyrsa init-pki
        # CN only for the CA: Easy-RSA 3.1 (24.04) refuses an external
        # commonName on build-server-full, whose CN is the name given.
        EASYRSA_REQ_CN="vps-autoscript" ./easyrsa build-ca nopass
        ./easyrsa build-server-full server nopass
    )
    # --genkey secret is OpenVPN 2.5+ syntax; 2.4 (Debian 10, Ubuntu
    # 20.04) wants --genkey --secret.
    if [[ "$(openvpn --version 2>/dev/null)" =~ OpenVPN\ 2\.[0-4]\. ]]; then
        openvpn --genkey --secret "$STATE_DIR/pki/ta.key"
    else
        openvpn --genkey secret "$STATE_DIR/pki/ta.key"
    fi
fi
install -m 644 "$STATE_DIR/pki/pki/ca.crt" /etc/openvpn/server/ca.crt
install -m 644 "$STATE_DIR/pki/pki/issued/server.crt" /etc/openvpn/server/server.crt
install -m 600 "$STATE_DIR/pki/pki/private/server.key" /etc/openvpn/server/server.key
install -m 600 "$STATE_DIR/pki/ta.key" /etc/openvpn/server/ta.key
for f in ca.crt server.crt server.key ta.key; do
    [[ -s "/etc/openvpn/server/$f" ]] || die "OpenVPN file $f missing/empty"
done
PAM_PLUGIN="$(dpkg -L openvpn | grep 'openvpn-plugin-auth-pam.so$' | awk 'NR == 1')"
[[ -n "$PAM_PLUGIN" && -e "$PAM_PLUGIN" ]] || die "OpenVPN PAM plugin not found in the distro package"

write_openvpn() {
    local proto="$1" subnet="$2" mgmt=10020
    # data-ciphers is OpenVPN 2.5+; 2.4 calls the same list ncp-ciphers
    # and refuses the unknown option.
    local cipher_directive="data-ciphers"
    if [[ "$(openvpn --version 2>/dev/null)" =~ OpenVPN\ 2\.[0-4]\. ]]; then
        cipher_directive="ncp-ciphers"
    fi
    [[ "$proto" == "udp" ]] && mgmt=10021
    local gateway="${subnet%.0}.1"
    # Explicit routes covering all IPv4 EXCEPT this server's own
    # /32, instead of redirect-gateway + a net_gateway exclusion.
    # Live 2026-12-17: HTTP Custom ignored the pushed exclusion
    # (zero panel hits after two reconnects, push reply correct),
    # and its core dropped inner packets to the server IP. An
    # explicit included-route list needs no exclusion support:
    # Android VpnService simply never routes the server IP into
    # the tunnel, so panel traffic goes direct. Fall back to
    # redirect-gateway only if the public IPv4 is unknown.
    local route_pushes=""
    if [[ "$SERVER_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        local -a octets
        IFS=. read -ra octets <<< "$SERVER_IPV4"
        local ip_int=$(( (octets[0]<<24) | (octets[1]<<16) | (octets[2]<<8) | octets[3] ))
        local prefix bit keep sibling mask
        for ((prefix=1; prefix<=32; prefix++)); do
            bit=$((1 << (32-prefix)))
            keep=$(( prefix == 1 ? 0 : (0xFFFFFFFF << (33-prefix)) & 0xFFFFFFFF ))
            sibling=$(( (ip_int & (keep | bit)) ^ bit ))
            mask=$(( (0xFFFFFFFF << (32-prefix)) & 0xFFFFFFFF ))
            route_pushes+="push \"route $((sibling>>24&255)).$((sibling>>16&255)).$((sibling>>8&255)).$((sibling&255)) $((mask>>24&255)).$((mask>>16&255)).$((mask>>8&255)).$((mask&255))\""$'\n'
        done
    else
        route_pushes='push "redirect-gateway def1 bypass-dhcp"'$'\n'
    fi
    cat > "/etc/openvpn/server/server-${proto}.conf" <<EOF
port 1194
proto ${proto}
dev tun-${proto}
topology subnet
server ${subnet} 255.255.255.0
ca ca.crt
cert server.crt
key server.key
dh none
ecdh-curve prime256v1
tls-crypt ta.key
plugin $PAM_PLUGIN login
verify-client-cert none
username-as-common-name
duplicate-cn
$route_pushes# Panel/domain live on this same public IP, and injector client
# cores silently drop inner packets addressed to their own server
# IP. allow-recursive-routing fixes that only inside the imported
# profile; pushed, it is rejected ("cannot be used in this context
# ([PUSH-OPTIONS])", seen live in HTTP Custom), and mssfix pushed
# is rejected the same way -- both stay profile-only. The pushed
# fix is DNS: the tunnel gateway resolver (openvpn_dns.py) answers
# the script domain with the gateway address, so the browser
# connects inside the tunnel to a different IP and the panel
# loads even when the app strips the profile line. It applies on
# reconnect, no profile re-download needed.
mssfix 1360
# Push ONLY the gateway resolver. OpenVPN clients accept at most
# 4 DNS servers total (profile + app defaults + pushed), and
# HTTP Custom already adds its own: pushing gateway + 1.1.1.1 +
# 8.8.8.8 overflowed the limit live ("maximum of 4 DNS servers")
# and the gateway entry was rejected, so the panel domain still
# resolved to the dropped public IP. The gateway resolver
# forwards everything else upstream (1.1.1.1/8.8.8.8), so no
# pushed fallback is needed and the one pushed slot is ours.
push "dhcp-option DNS $gateway"
# Belt and braces that does not depend on client DNS at all:
# route this server's own public IP via the client's physical
# gateway, so panel/domain traffic bypasses the tunnel and
# connects direct (TLS still encrypted; the endpoint IP is
# already visible to the carrier as the VPN server). Live
# proof 2026-12-17: HTTP Custom + Chrome/Android DNS bypassed
# the tunnel resolver entirely, the domain resolved to the
# public IP inside the tunnel, and the client core dropped
# those inner packets -- no panel hit ever reached the box.
# A pushed route applies on reconnect with the existing
# profile; the fresh profile carries the same line in case an
# app ignores pushed routes. IPv6 needs no line: the tunnel
# is IPv4-only, so AAAA traffic already goes direct.
push "route $SERVER_IPV4 255.255.255.255 net_gateway"
keepalive 10 60
$cipher_directive AES-256-GCM
# fallback for old clients that only send cipher; no auth line:
# AEAD ciphers authenticate themselves, and an auth digest here only
# produced inconsistent auth/keysize/link-mtu warnings.
cipher AES-256-GCM
persist-key
persist-tun
status /var/log/openvpn-${proto}-status.log 1
status-version 2
management 127.0.0.1 $mgmt
script-security 2
client-connect "$LIB_DIR/manage.py openvpn-client-connect"
verb 3
EOF
}
write_openvpn tcp 10.8.0.0
write_openvpn udp 10.9.0.0

# Tunnel-gateway DNS (see the push comment above). Binds only
# 10.8.0.1/10.9.0.1 and answers only tunnel clients; the public
# UDP 53 multiplexer is a different address and process.
cat > "$STATE_DIR/openvpn-dns.json" <<EOF
{"domain": "$DOMAIN", "listeners": [{"address": "10.8.0.1", "network": "10.8.0.0/24"}, {"address": "10.9.0.1", "network": "10.9.0.0/24"}], "upstreams": ["1.1.1.1", "8.8.8.8"], "port": 53}
EOF
chmod 644 "$STATE_DIR/openvpn-dns.json"
cat > /etc/systemd/system/vps-autoscript-openvpn-dns.service <<EOF
[Unit]
Description=DNS for OpenVPN clients on the tunnel gateways (vps-autoscript)
After=network-online.target openvpn-server@server-tcp.service openvpn-server@server-udp.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/openvpn_dns.py $STATE_DIR/openvpn-dns.json
Restart=on-failure
RestartSec=3
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# One generator, shared with account creation, writes client-tcp.ovpn,
# client-udp.ovpn and the download index.html.
"$LIB_DIR/manage.py" refresh-openvpn-clients
for f in client-tcp.ovpn client-udp.ovpn index.html; do
    [[ -s "$STATE_DIR/clients/$f" ]] || die "OpenVPN download $f missing/empty"
done

# NAT for OpenVPN, plus the Hysteria2 port-hopping redirect. Idempotent,
# run on boot after UFW, and run again by the Hysteria2 section below
# (a rerun's nat unit is already active, so enable --now alone would
# never apply a rule this version added).
cat > "$LIB_DIR/nat.sh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
IFACE="$(ip -4 route show default | awk '{print $5; exit}')"
[ -n "$IFACE" ] || { echo "no default interface" >&2; exit 1; }
# Every -C check is silenced both ways: iptables-nft prints the
# matching rule to stdout, so 2>/dev/null alone put ten iptables
# lines into every ports change and the installer log.
for net in 10.8.0.0/24 10.9.0.0/24 10.10.0.0/24; do
    iptables -t nat -C POSTROUTING -s "$net" -o "$IFACE" -j MASQUERADE >/dev/null 2>&1 \
        || iptables -t nat -A POSTROUTING -s "$net" -o "$IFACE" -j MASQUERADE
    iptables -C FORWARD -s "$net" -j ACCEPT >/dev/null 2>&1 \
        || iptables -A FORWARD -s "$net" -j ACCEPT
    iptables -C FORWARD -d "$net" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 \
        || iptables -A FORWARD -d "$net" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    # Clamp inner TCP MSS to the tunnel path MTU both ways, plus
    # locally generated replies to tunnel clients (hairpin panel
    # traffic), so big TLS flights never stall on fragmentation.
    for chain in FORWARD OUTPUT; do
        iptables -t mangle -C "$chain" -d "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1 \
            || iptables -t mangle -A "$chain" -d "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    done
    iptables -t mangle -C FORWARD -s "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1 \
        || iptables -t mangle -A FORWARD -s "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
done
# Hysteria2 port hopping: UDP 20000-30000 addressed to this box lands
# on the one daemon on 443, so a client can hop ports without the server
# holding ten thousand sockets. The destination must be local: the old
# rule had no such match, so an OpenVPN client sending UDP through this
# box to an internet host on 20000-30000 was redirected here too, which
# would break the all-outgoing-ports-open promise for forwarded clients.
# Add the narrow rule first, then remove every copy of the old broad
# one, so hopping never has a gap on a rerun. Locally generated traffic
# never sees PREROUTING either way.
iptables -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL --dport 20000:30000 -j REDIRECT --to-ports 443 >/dev/null 2>&1 \
    || iptables -t nat -A PREROUTING -p udp -m addrtype --dst-type LOCAL --dport 20000:30000 -j REDIRECT --to-ports 443
while iptables -t nat -D PREROUTING -p udp --dport 20000:30000 -j REDIRECT --to-ports 443 2>/dev/null; do
    :
done
EOF
chmod 755 "$LIB_DIR/nat.sh"
cat > /etc/systemd/system/vps-autoscript-nat.service <<EOF
[Unit]
Description=NAT and Hysteria2 hopping redirect for vps-autoscript
After=network-online.target ufw.service
Wants=network-online.target
Before=openvpn-server@server-tcp.service openvpn-server@server-udp.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$LIB_DIR/nat.sh

[Install]
WantedBy=multi-user.target
EOF

# --- SOCKS5 on 1080, authenticated -----------------------------------------
# Ubuntu's dante-server is built with PAM, so the same tunnel accounts
# work here, and only those: pam_succeed_if keeps root and any other
# system account out. Private destinations are blocked before the pass
# rule, so a SOCKS login cannot be turned into a route to the loopback
# Xray API or the UDP gateway. No open proxy, ever.
step "Configuring authenticated SOCKS5 on 1080"
if [[ -n "$DANTE_PKG" ]]; then
# A rerun after an OS upgrade may find our own danted.service from a
# distro without Dante; it would shadow the distro unit, so remove
# exactly that file (identified by what it runs) and nothing else.
if grep -qs 'socks5_proxy.py' /etc/systemd/system/danted.service; then
    rm -f /etc/systemd/system/danted.service
    systemctl daemon-reload
fi
cat > /etc/pam.d/danted <<'EOF' 
auth required pam_succeed_if.so user ingroup vps-tunnel
auth include common-auth
account include common-account
EOF
SERVER_IPV6="$(ip -6 addr show "$IFACE" scope global 2>/dev/null | awk '/inet6/{split($2,a,"/"); print a[1]; exit}')"
DANTE_EXTERNAL6=""
[[ -n "$SERVER_IPV6" ]] && DANTE_EXTERNAL6="external: $SERVER_IPV6"
cat > /etc/danted.conf <<EOF
# vps-autoscript SOCKS5. Regenerated by install.sh.
logoutput: /var/log/vps-autoscript/danted.log
internal: 0.0.0.0 port = 1080
external: $SERVER_IPV4
$DANTE_EXTERNAL6
udp.connectdst: no
timeout.io.udp: 600
# 5s: most tracker-listed peers are dead/NATed; failing fast
# frees the client slot to try the next peer (was 10s, 79% timeouts).
timeout.connect: 5
socksmethod: pam.username none
clientmethod: none
user.privileged: root
user.unprivileged: nobody

client pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: error
}

socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: udpreply
    socksmethod: none
    log: connect
}
socks block {
    from: 0.0.0.0/0 to: 127.0.0.0/8
}
socks block {
    from: 0.0.0.0/0 to: 10.0.0.0/8
}
socks block {
    from: 0.0.0.0/0 to: 172.16.0.0/12
}
socks block {
    from: 0.0.0.0/0 to: 192.168.0.0/16
}
socks block {
    from: 0.0.0.0/0 to: 169.254.0.0/16
}
socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: connect udpassociate
    socksmethod: pam.username
    udp.portrange: 40000-40999
    log: connect disconnect
}
EOF
install -d -m 750 -o "$XRAY_USER" -g root /var/log/vps-autoscript
touch /var/log/vps-autoscript/danted.log
# Owned like the Xray log beside it: logrotate runs as that user
# (su $XRAY_USER), and a root-owned 640 danted.log made every
# daily logrotate fail with Permission denied. Dante's
# privileged process is root, so it still writes the log.
chown "$XRAY_USER":root /var/log/vps-autoscript/danted.log
chmod 640 /var/log/vps-autoscript/danted.log
# Ubuntu's danted unit mounts /var read-only; the watcher needs its
# connect log, so allow exactly that directory back.
install -d /etc/systemd/system/danted.service.d
# Dante resolves SOCKS domain destinations with getaddrinfo and
# takes the first answer. Trackers publish AAAA records, so the
# first answer is IPv6, but a UDP association from an IPv4 client
# binds the IPv4 external address and every such datagram dies
# ("could not bind udp address ... Invalid argument") - UDP
# trackers time out while the same tracker by IPv4 works. Give
# danted (only danted, via a bind mount) a gai.conf that prefers
# IPv4 answers; IPv6-only names still resolve to their AAAA.
printf 'precedence ::ffff:0:0/96  100\n' > /etc/vps-autoscript/gai.conf
touch /etc/gai.conf
cat > /etc/systemd/system/danted.service.d/vps-autoscript.conf <<'EOF2'
[Service]
ReadWritePaths=/var/log/vps-autoscript
BindReadOnlyPaths=/etc/vps-autoscript/gai.conf:/etc/gai.conf
EOF2
systemctl daemon-reload
danted -V -f /etc/danted.conf
else
# No Dante in this distro (Debian 13 dropped it): the same port, the
# same tunnel accounts, the same private-destination refusal and the
# same log file, served by this script's own socks5_proxy.py under
# the same unit name, so status, limits and verification do not care
# which implementation is running.
install -d -m 750 -o "$XRAY_USER" -g root /var/log/vps-autoscript
touch /var/log/vps-autoscript/danted.log
chown "$XRAY_USER":root /var/log/vps-autoscript/danted.log
chmod 640 /var/log/vps-autoscript/danted.log
cat > /etc/systemd/system/danted.service <<EOF
[Unit]
Description=Authenticated SOCKS5 on 1080 (vps-autoscript)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/socks5_proxy.py 1080
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
fi

# SOCKS4 (1081) + HTTP proxy (3128): same tunnel accounts, same log.
# SOCKS4 userid must be username:password (protocol has no password
# field; a bare username is refused, never an open proxy). HTTP proxy
# takes Proxy-Authorization Basic, for APN/browser use.
cat > /etc/systemd/system/vps-autoscript-proxy.service <<EOF
[Unit]
Description=Authenticated SOCKS4 1081 + HTTP proxy 3128 (vps-autoscript)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/socks5_proxy.py proxy
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

# --- SlowDNS (iodine), legacy and off ---------------------------------------
# UDP 53 belongs to the Hysteria2/DNSTT multiplexer below, and one port
# cannot be bound twice, so iodine is no longer a thing this installer
# offers: the unit and setup script stay only so an older install can be
# switched off cleanly, and the setup script refuses to set iodine up
# while the multiplexer unit exists -- the same refusal the menu makes.
# The DNS tunnel here is DNSTT, set up with "menu dnstt setup".
cat > /etc/systemd/system/vps-autoscript-slowdns.service <<EOF
[Unit]
Description=SlowDNS iodine tunnel (vps-autoscript, legacy)
After=network-online.target vps-autoscript-nat.service
Wants=network-online.target
ConditionPathExists=$STATE_DIR/slowdns.env

[Service]
Type=simple
EnvironmentFile=$STATE_DIR/slowdns.env
RuntimeDirectory=iodine
ExecStart=/usr/sbin/iodined -f -u iodine -t /run/iodine \$IODINED_ARGS -P \${IODINED_PASSWORD}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
cat > "$LIB_DIR/slowdns-setup.sh" <<'EOF'
#!/usr/bin/env bash
# Legacy SlowDNS setup for vps-autoscript, using Ubuntu's iodine.
# UDP 53 is the Hysteria2/DNSTT multiplexer on any current install, so
# setup refuses while that unit exists; --disable still works, and the
# DNS tunnel to use instead is DNSTT (menu dnstt setup).
#
# Before running this, delegate a subdomain to this server in DNS, e.g.
#   ns.example.com.      A    <this server IPv4>
#   t.example.com.       NS   ns.example.com.
# then run, as root:
#   slowdns-setup.sh --ns t.example.com
# The password is prompted for (or read from $SLOWDNS_PASSWORD), never
# taken on the command line. --disable stops and disables the tunnel.
set -Eeuo pipefail
STATE_DIR="/etc/vps-autoscript"
NS_DOMAIN=""
DISABLE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --ns) NS_DOMAIN="${2:?--ns needs the delegated subdomain}"; shift 2 ;;
        --disable) DISABLE=1; shift ;;
        -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
if [ "$DISABLE" -eq 1 ]; then
    systemctl disable --now vps-autoscript-slowdns
    # 53/udp stays open on purpose: it is the Hysteria2/DNSTT
    # multiplexer now, not iodine's rule to take away.
    echo "SlowDNS disabled. $STATE_DIR/slowdns.env kept; delete it to forget the password."
    exit 0
fi
if [ -e /etc/systemd/system/vps-autoscript-udp53.service ]; then
    echo "UDP 53 is the Hysteria2/DNSTT multiplexer on this server, so iodine cannot have the port as well." >&2
    echo "Use DNSTT for a DNS tunnel: menu dnstt setup" >&2
    echo "(Removing the multiplexer on purpose first is the only way back to iodine.)" >&2
    exit 1
fi
if [ -z "$NS_DOMAIN" ]; then
    read -r -p "Delegated NS subdomain (e.g. t.example.com): " NS_DOMAIN
fi
case "$NS_DOMAIN" in
    *[!A-Za-z0-9.-]*|.*|*..*|*.)
        echo "that does not look like a domain: $NS_DOMAIN" >&2; exit 1 ;;
esac
case "$NS_DOMAIN" in *.*) ;; *) echo "give a full subdomain" >&2; exit 1 ;; esac
PASSWORD="${SLOWDNS_PASSWORD:-}"
if [ -z "$PASSWORD" ]; then
    read -r -s -p "iodine password (max 32 chars): " PASSWORD; echo
fi
# iodine uses at most 32 characters, and the value lives in a systemd
# environment file, so keep it to characters that need no quoting.
case "$PASSWORD" in
    ""|*[!A-Za-z0-9._-]*)
        echo "password must be 1-32 characters of A-Za-z0-9._-" >&2; exit 1 ;;
esac
[ "${#PASSWORD}" -le 32 ] || { echo "password is longer than 32 characters" >&2; exit 1; }
# Listen on the interface address only: systemd-resolved owns
# 127.0.0.53:53, and 0.0.0.0:53 would collide with it.
LISTEN_IP="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
PUBLIC_IP="$(curl -4 -fsS --max-time 10 https://api.ipify.org || true)"
case "$PUBLIC_IP" in *[!0-9.]*|"") PUBLIC_IP="$LISTEN_IP" ;; esac
[ -n "$LISTEN_IP" ] || { echo "could not detect the interface IPv4" >&2; exit 1; }
umask 077
cat > "$STATE_DIR/slowdns.env" <<ENVEOF
IODINED_ARGS=-c -d dns0 -l $LISTEN_IP -n $PUBLIC_IP 10.10.0.1/24 $NS_DOMAIN
IODINED_PASSWORD=$PASSWORD
ENVEOF
chmod 600 "$STATE_DIR/slowdns.env"
# UDP 53 is a script port in either Ports mode; still make sure the
# NAT rules are there.
if [ -x /usr/local/lib/vps-autoscript/nat.sh ]; then
    /usr/local/lib/vps-autoscript/nat.sh
fi
systemctl daemon-reload
systemctl enable --now vps-autoscript-slowdns
sleep 2
if ! ss -uln | awk '{print $4}' | grep -E '[:.]53$' >/dev/null; then
    echo "iodined is not listening on 53/udp; see: journalctl -u vps-autoscript-slowdns" >&2
    exit 1
fi
echo "SlowDNS up: iodine on $LISTEN_IP:53/udp for $NS_DOMAIN, tunnel 10.10.0.1/24."
echo "Clients need an iodine client, that subdomain and the password."
echo "Check the delegation from elsewhere with: dig +short NS $NS_DOMAIN"
EOF
chmod 755 "$LIB_DIR/slowdns-setup.sh"

# --- Hysteria2, the UDP 53 multiplexer and DNSTT ---------------------------
# Three Hysteria2 routes to the one daemon, all up at the same time:
# UDP 443 direct, UDP 20000-30000 redirected to 443 for port hopping
# (nat.sh above), and UDP 53 through udp53_mux.py. The multiplexer owns
# 53 because DNSTT wants it too: strictly validated TXT queries for the
# delegated DNSTT zone go to dnstt-server on 127.0.0.1:10053 (upstream
# OpenSSH on 127.0.0.1:2223), every other DNS query is dropped, so this is
# never an open resolver, and non-DNS traffic -- QUIC -- goes to
# Hysteria2 on 127.0.0.1:443. That is why iodine cannot have the port
# any more.
#
# No extra prompt here. Hysteria2 on 53 works before any delegation
# exists, and DNSTT needs DNS records only the operator can create, so
# the binary and unit are installed now and "menu dnstt setup" switches
# it on later; the summary at the end prints the records it will need.
# This section runs after TLS and the state file on purpose: the config
# the menu renders names the certificate and the accounts.
step "Installing Hysteria2 $HYSTERIA_VERSION, the UDP 53 multiplexer and DNSTT"


if [[ -s "$LIB_DIR/hysteria" && "$(sha256_of "$LIB_DIR/hysteria")" == "$HYSTERIA_SHA256" ]]; then
    log "Hysteria2 $HYSTERIA_VERSION already present and hash-verified; not downloading it again"
else
    HYSTERIA_TMP="$(mktemp "$LIB_DIR/.hysteria.XXXXXX")"
    if ! curl -fsSL --retry 3 "$HYSTERIA_URL" -o "$HYSTERIA_TMP"; then
        rm -f "$HYSTERIA_TMP"
        die "Hysteria2 download failed: $HYSTERIA_URL"
    fi
    if [[ ! -s "$HYSTERIA_TMP" || "$(sha256_of "$HYSTERIA_TMP")" != "$HYSTERIA_SHA256" ]]; then
        rm -f "$HYSTERIA_TMP"
        die "Hysteria2 $HYSTERIA_VERSION hash mismatch against the pinned sha256; refusing the binary"
    fi
    chmod 755 "$HYSTERIA_TMP"
    # Rename, never truncate in place: a rerun may be replacing the
    # binary a running daemon is executing.
    mv "$HYSTERIA_TMP" "$LIB_DIR/hysteria"
fi
chmod 755 "$LIB_DIR/hysteria"

# DNSTT from source, and only when it is actually missing or the pin has
# moved: git and a Go toolchain are a few hundred megabytes a 1 GB VPS
# should not be given on every rerun for nothing. Both binaries are
# built -- the client costs one more small build and is what an admin
# tests the tunnel with. Toolchain choice is at the build below.
DNSTT_MARKER="$LIB_DIR/dnstt.version"
if [[ -x "$LIB_DIR/dnstt-server" && -x "$LIB_DIR/dnstt-client" ]] \
        && [[ "$(cat "$DNSTT_MARKER" 2>/dev/null || true)" == "$DNSTT_TAG $DNSTT_COMMIT" ]]; then
    log "DNSTT $DNSTT_TAG already built; not rebuilding it"
else
    log "Building DNSTT $DNSTT_TAG from its pinned commit (needs network for Go modules)"
    apt-get -o DPkg::Lock::Timeout=600 install -y git
    DNSTT_TMP="$(mktemp -d)"
    trap 'rm -rf "$DNSTT_TMP"' EXIT
    # DNSTT's go.mod needs Go 1.21+. Use the distro package where one
    # is new enough (golang-1.23 on Ubuntu 22.04+, 1.22 on Ubuntu
    # 20.04, 1.24 on Debian 13); Debian 10/11/12 package nothing new
    # enough, so there the official Go tarball is downloaded pinned
    # by sha256 into the temp directory, used for this build only,
    # and removed with it. GOTOOLCHAIN=local below still stops Go
    # fetching a different toolchain than the one chosen here.
    GO_BIN=""
    for go_pkg in golang-1.24 golang-1.23 golang-1.22 golang-1.21; do
        if apt-cache policy "$go_pkg" 2>/dev/null | grep 'Candidate: [0-9]' >/dev/null; then
            apt-get -o DPkg::Lock::Timeout=600 install -y "$go_pkg"
            GO_BIN="/usr/lib/go-${go_pkg#golang-}/bin/go"
            break
        fi
    done
    if [[ -z "$GO_BIN" ]]; then
        if ! curl -fsSL --retry 3 "$GO_TARBALL_URL" -o "$DNSTT_TMP/go.tgz"; then
            die "Go $GO_VERSION download failed: $GO_TARBALL_URL"
        fi
        if [[ "$(sha256_of "$DNSTT_TMP/go.tgz")" != "$GO_TARBALL_SHA256" ]]; then
            die "Go $GO_VERSION tarball hash mismatch against the pinned sha256; refusing it"
        fi
        tar -xzf "$DNSTT_TMP/go.tgz" -C "$DNSTT_TMP"
        GO_BIN="$DNSTT_TMP/go/bin/go"
    fi
    [[ -x "$GO_BIN" ]] || die "Go toolchain installed but $GO_BIN is missing"
    # Upstream is dumb HTTP git: no shallow clones. Full clone, then the tag.
    git clone --quiet "$DNSTT_REPO" "$DNSTT_TMP/src"
    git -C "$DNSTT_TMP/src" checkout --quiet "$DNSTT_TAG"
    DNSTT_GOT="$(git -C "$DNSTT_TMP/src" rev-parse HEAD)"
    [[ "$DNSTT_GOT" == "$DNSTT_COMMIT" ]] \
        || die "DNSTT tag $DNSTT_TAG is commit $DNSTT_GOT, not the pinned $DNSTT_COMMIT; refusing to build it"
    for dnstt_part in dnstt-server dnstt-client; do
        [[ -d "$DNSTT_TMP/src/$dnstt_part" ]] \
            || die "DNSTT source has no $dnstt_part directory; the upstream layout has changed"
    done
    # One CPU, one binary at a time, caches in the temp directory: this
    # has to build on a 1 GB box (the swapfile above is the backstop),
    # not be killed by parallel compilers. GOTOOLCHAIN=local so Go can
    # never quietly download a different toolchain than the distro one.
    (
        export HOME="$DNSTT_TMP/home" GOPATH="$DNSTT_TMP/gopath" \
            GOCACHE="$DNSTT_TMP/gocache" CGO_ENABLED=0 GOMAXPROCS=1 \
            GOMEMLIMIT=512MiB GOTOOLCHAIN=local
        mkdir -p "$HOME"
        for dnstt_part in dnstt-server dnstt-client; do
            (cd "$DNSTT_TMP/src/$dnstt_part" \
                && "$GO_BIN" build -trimpath -o "$DNSTT_TMP/$dnstt_part" .)
        done
    )
    for dnstt_part in dnstt-server dnstt-client; do
        [[ -s "$DNSTT_TMP/$dnstt_part" ]] || die "DNSTT build produced no $dnstt_part"
        install -m 755 "$DNSTT_TMP/$dnstt_part" "$LIB_DIR/.$dnstt_part.new"
        mv "$LIB_DIR/.$dnstt_part.new" "$LIB_DIR/$dnstt_part"
    done
    printf '%s %s\n' "$DNSTT_TAG" "$DNSTT_COMMIT" > "$DNSTT_MARKER"
    chmod 644 "$DNSTT_MARKER"
    rm -rf "$DNSTT_TMP"
    trap - EXIT
fi

# Official Ookla Speedtest CLI. Proprietary, under Ookla's own terms
# (not GPL; running a test accepts Ookla's licence and GDPR terms), so
# it is downloaded from Ookla here and never bundled in the repo. This
# one stage is allowed to fail: a speed test is a tool, not the stack,
# so a network that cannot reach install.speedtest.net gets a clear
# warning and a working server, and manage.py retries this same pinned
# download on the first test. A hash mismatch is refused either way --
# never installed, and an unverified binary already sitting there is
# removed rather than quietly trusted by that retry.
step "Installing the official Ookla Speedtest CLI $SPEEDTEST_VERSION"
if [[ -x "$LIB_DIR/speedtest" && "$(sha256_of "$LIB_DIR/speedtest")" == "$SPEEDTEST_BIN_SHA256" ]]; then
    log "Ookla Speedtest $SPEEDTEST_VERSION already present and hash-verified; not downloading it again"
else
    SPEEDTEST_TMP="$(mktemp -d)"
    if ! curl -fsSL --retry 3 --max-time 120 "$SPEEDTEST_URL" -o "$SPEEDTEST_TMP/speedtest.tgz"; then
        warn "Ookla Speedtest download failed: $SPEEDTEST_URL -- the install continues without it, and the first speed test will retry the download"
    elif [[ "$(sha256_of "$SPEEDTEST_TMP/speedtest.tgz")" != "$SPEEDTEST_SHA256" ]]; then
        warn "Ookla Speedtest tarball hash mismatch against the pinned sha256; refusing it. The install continues without it, and the first speed test will retry"
    elif ! tar -xzf "$SPEEDTEST_TMP/speedtest.tgz" -C "$SPEEDTEST_TMP" speedtest; then
        warn "the verified Ookla Speedtest tarball could not be unpacked; the install continues without it, and the first speed test will retry"
    elif [[ ! -s "$SPEEDTEST_TMP/speedtest" || "$(sha256_of "$SPEEDTEST_TMP/speedtest")" != "$SPEEDTEST_BIN_SHA256" ]]; then
        warn "the speedtest binary inside the Ookla tarball does not match its pinned sha256; refusing it. The install continues without it"
    elif install -m 755 "$SPEEDTEST_TMP/speedtest" "$LIB_DIR/.speedtest.new" \
            && mv "$LIB_DIR/.speedtest.new" "$LIB_DIR/speedtest"; then
        log "Ookla Speedtest $SPEEDTEST_VERSION installed, pinned hash verified"
    else
        warn "Ookla Speedtest downloaded and verified, but could not be installed at $LIB_DIR/speedtest; the install continues without it"
    fi
    rm -rf "$SPEEDTEST_TMP"
    if [[ -e "$LIB_DIR/speedtest" && "$(sha256_of "$LIB_DIR/speedtest")" != "$SPEEDTEST_BIN_SHA256" ]]; then
        rm -f "$LIB_DIR/speedtest"
        warn "removed an unverified $LIB_DIR/speedtest, so the first speed test downloads the pinned one"
    fi
fi

# The menu owns hysteria.yaml (accounts, the stats secret, any-SNI TLS);
# render it here, without restarting, so a fresh install and a rerun
# both start the daemon on a config that matches the state file. It is
# started with the rest of the stack below.
"$LIB_DIR/manage.py" render-hysteria --no-restart
[[ -s "$STATE_DIR/hysteria.yaml" ]] || die "hysteria.yaml missing/empty after render-hysteria"

# The multiplexer binds the interface address, never the wildcard
# (systemd-resolved holds 127.0.0.53:53) and never necessarily the public
# address ipify reported, which on a NATed VPS is not an address this
# box can bind at all.
MUX_IPV4="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
[[ "$MUX_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$MUX_IPV4" != "0.0.0.0" ]] \
    || die "could not detect the interface IPv4 for the UDP 53 multiplexer"
# A reinstall must not forget a delegation. An existing udp53.json keeps
# its zone exactly (only the listen address is refreshed, and the two
# loopback backends restated); with no config yet, the zone comes from
# the state file if DNSTT was set up, and is empty otherwise -- empty is
# a working state, not an error: DNS is dropped and Hysteria2 on 53
# still works. A corrupt config is refused rather than overwritten,
# because overwriting it is exactly how a zone would be lost.
MUX_IPV4="$MUX_IPV4" STATE_DIR="$STATE_DIR" python3 - <<'PY'
import json, os, sys
state_dir = os.environ["STATE_DIR"]
path = f"{state_dir}/udp53.json"
zone = ""
if os.path.exists(path):
    try:
        with open(path, encoding="utf-8") as fh:
            zone = json.load(fh).get("zone", "")
    except (OSError, ValueError, AttributeError) as exc:
        sys.exit(f"{path} cannot be read ({exc}); refusing to overwrite "
                 "it and lose the DNSTT zone it may hold")
    if not isinstance(zone, str):
        sys.exit(f"{path} has a zone that is not text; refusing it")
else:
    with open(f"{state_dir}/state.json", encoding="utf-8") as fh:
        info = json.load(fh).get("dnstt") or {}
    if isinstance(info, dict) and info.get("enabled") \
            and isinstance(info.get("domain"), str):
        zone = info["domain"]
config = {"listen_ip": os.environ["MUX_IPV4"], "listen_port": 53,
          "zone": zone, "dnstt": "127.0.0.1:10053",
          "hysteria": "127.0.0.1:443"}
tmp = f"{path}.new"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(config, fh, indent=2)
    fh.write("\n")
os.chmod(tmp, 0o644)   # no secret in here; the mux does not run as root
os.replace(tmp, path)
print(f"UDP 53 multiplexer on {config['listen_ip']}:53, "
      f"DNSTT zone {zone or '(none yet)'}")
PY

# Root, because hysteria.yaml is 0600 (every account password is in it),
# the TLS key is 0640 and 443 is a privileged port.
cat > /etc/systemd/system/vps-autoscript-hysteria.service <<EOF
[Unit]
Description=Hysteria2 UDP 443 and port hopping (vps-autoscript)
After=network-online.target vps-autoscript-nat.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=$LIB_DIR/hysteria server -c $STATE_DIR/hysteria.yaml
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
# The multiplexer parses whatever the internet sends to UDP 53, so it
# gets a dynamic user and the one capability binding 53 needs, not root.
# network-online, not network: it binds one specific interface address,
# which has to have been assigned first.
cat > /etc/systemd/system/vps-autoscript-udp53.service <<EOF
[Unit]
Description=UDP 53 multiplexer, Hysteria2 and DNSTT (vps-autoscript)
After=network-online.target vps-autoscript-hysteria.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/udp53_mux.py $STATE_DIR/udp53.json
Restart=on-failure
RestartSec=3
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
# -mtu is the largest DNS response payload dnstt-server will send,
# and it does not clamp per query -- a resolver advertising less than
# -mtu gets FORMERR and no tunnel at all. The selector offers only
# 1231 first (this project's default, because a real resolver class
# advertises exactly that and its queries are rejected at 1232),
# upstream's own 1232 default (the DNS Flag Day size, 1 byte more
# per response), and the slower 1024/512 compatibility fallbacks;
# never higher, because a few percent where every resolver allows it
# is not worth a tunnel that stops working on carrier resolvers.
# Missing/invalid state (published v1.0.1 saved no dnstt.mtu) means
# 1231; an explicit valid value is never overridden -- see the
# migration note at DNSTT_MTUS in manage.py.
# The saved value lives in state and manage.py writes it into
# dnstt.env. This rerun call rewrites an existing env file from state
# before the unit can start (an env from before the selector gains
# DNSTT_MTU; an absent one stays absent, so off stays off), and the
# unit's Environment=1231 sits under the file as a second belt:
# systemd documents that EnvironmentFile settings override
# Environment=, and ExecStart has no shell ${VAR:-default} at all, so
# a domain-only env can never expand to an empty -mtu.
"$LIB_DIR/manage.py" render-dnstt-env
# Installed always, started only when the menu has set DNSTT up: the
# condition is the env file "menu dnstt setup" writes (and "disable"
# removes), so an enabled-but-unconfigured unit can never crash-loop.
# No ssh unit dependency: OpenSSH may be socket- or service-
# activated, and dnstt-server dials 127.0.0.1:2223 per session.
cat > /etc/systemd/system/vps-autoscript-dnstt.service <<EOF
[Unit]
Description=DNSTT DNS tunnel to OpenSSH (vps-autoscript)
After=network-online.target
Wants=network-online.target
ConditionPathExists=$STATE_DIR/dnstt.env

[Service]
Type=simple
Environment=DNSTT_MTU=1231
EnvironmentFile=$STATE_DIR/dnstt.env
ExecStart=$LIB_DIR/dnstt-server -udp 127.0.0.1:10053 -mtu \${DNSTT_MTU} -privkey-file $STATE_DIR/dnstt/server.key \$DNSTT_DOMAIN 127.0.0.1:2223
Restart=on-failure
RestartSec=5
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# Apply the hopping redirect now as well as on boot, and take UDP 53 off
# iodine if an older install left it there: the multiplexer cannot bind
# a port iodined is holding, and failing the whole install over a tunnel
# this version replaces would help nobody. Its env file is kept.
"$LIB_DIR/nat.sh"
if systemctl is-active --quiet vps-autoscript-slowdns 2>/dev/null \
        || systemctl is-enabled --quiet vps-autoscript-slowdns 2>/dev/null; then
    warn "iodine SlowDNS held UDP 53; disabling it, because the Hysteria2/DNSTT multiplexer owns the port now (use: menu dnstt setup). $STATE_DIR/slowdns.env is kept."
    systemctl disable --now vps-autoscript-slowdns
fi

# --- Timers and boot units (the cron jobs of other scripts, as systemd) ---
step "Installing timers and service units"
cat > /etc/systemd/system/vps-autoscript-enforce.service <<EOF
[Unit]
Description=Enforce vps-autoscript quotas and IP limits
After=network.target xray.service

[Service]
Type=oneshot
ExecStart=$LIB_DIR/manage.py enforce
EOF
cat > /etc/systemd/system/vps-autoscript-enforce.timer <<'EOF'
[Unit]
Description=Check vps-autoscript quotas and IP limits every 15 seconds

[Timer]
OnBootSec=1min
OnUnitActiveSec=15s
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/vps-autoscript-session-watch.service <<EOF
[Unit]
Description=Enforce SSH session limits within a second of login
After=network.target dropbear.service

[Service]
Type=simple
ExecStart=$LIB_DIR/manage.py watch-sessions
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/vps-autoscript-prune.service <<EOF
[Unit]
Description=Remove expired vps-autoscript accounts
After=network.target

[Service]
Type=oneshot
ExecStart=$LIB_DIR/manage.py prune
EOF
cat > /etc/systemd/system/vps-autoscript-prune.timer <<'EOF'
[Unit]
Description=Daily vps-autoscript expiry check

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/vps-autoscript-autobackup.service <<EOF
[Unit]
Description=Daily vps-autoscript backup (local, plus rclone if configured)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$LIB_DIR/manage.py backup --auto
EOF
cat > /etc/systemd/system/vps-autoscript-autobackup.timer <<'EOF'
[Unit]
Description=Daily vps-autoscript autobackup

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
# Speed limit and fq pacing: tc state does not survive a reboot, the
# stored rate does. "limit-speed apply" reapplies a stored HTB limit,
# and with no limit set puts fq pacing on the default interface --
# default_qdisc=fq alone never reached it, because the device exists
# before the sysctl file is applied. fq is best effort and exits 0, so
# a kernel without it cannot fail the boot; a custom qdisc tree is left
# alone either way. The same call puts initcwnd 20 on the one
# main-table default route per family, replaying that route exactly
# (see initcwnd_command in manage.py); it is a route attribute, not a
# sysctl, so it needs this unit, and the enforce timer repeats the
# check for a DHCP/RA route that arrives after network-online or a
# renewal that replaces it. Best effort like fq, custom or multiple
# defaults left alone, and nothing written to netplan/networkd.
cat > /etc/systemd/system/vps-autoscript-tc.service <<EOF
[Unit]
Description=Reapply the vps-autoscript speed limit
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$LIB_DIR/manage.py limit-speed apply

[Install]
WantedBy=multi-user.target
EOF
# The Telegram bot exists but is NOT enabled: it needs a token the
# operator supplies. Auto reboot units are not written here at all --
# manage.py owns them dynamically (see "auto-reboot ensure" below), so
# a rerun can never overwrite the operator's interval with a default.
cat > /etc/systemd/system/vps-autoscript-telegram.service <<EOF
[Unit]
Description=vps-autoscript Telegram bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-$STATE_DIR/telegram.env
ExecStart=/usr/bin/python3 $LIB_DIR/telegram_bot.py
Restart=on-failure
RestartSec=5
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

# Log cleaning, the logrotate way. copytruncate because Xray keeps the
# access log open; su matches the directory owner logrotate insists on.
cat > /etc/logrotate.d/vps-autoscript <<EOF
/var/log/vps-autoscript/*.log {
    daily
    rotate 14
    compress
    missingok
    notifempty
    copytruncate
    su $XRAY_USER root
}
/var/log/vps-autoscript-install.log {
    monthly
    rotate 6
    compress
    missingok
    notifempty
    copytruncate
}
EOF

systemctl daemon-reload
# Auto reboot, through manage.py: fresh box stays off with no units, a
# rerun keeps the stored 6h/12h/24h/30d choice and a healthy timer's
# countdown, and an enabled legacy daily timer migrates to 24h.
AUTO_REBOOT_SUMMARY="$("$LIB_DIR/manage.py" auto-reboot ensure)"
systemctl enable --now vps-autoscript-stunnel ssh-ws ovpn-ws \
    vps-autoscript-ssh-payload \
    vps-autoscript-udpgw@7100 vps-autoscript-udpgw@7200 \
    vps-autoscript-udpgw@7300 vps-autoscript-nat \
    openvpn-server@server-tcp openvpn-server@server-udp \
    vps-autoscript-openvpn-dns \
    vps-autoscript-tc vps-autoscript-enforce.timer \
    vps-autoscript-session-watch \
    vps-autoscript-prune.timer vps-autoscript-autobackup.timer
# Restarted as well as enabled, for the same rerun reason as Hysteria2
# below: enable --now leaves a running Python proxy on the old code.
systemctl restart ssh-ws ovpn-ws vps-autoscript-ssh-payload vps-autoscript-session-watch
# OpenVPN too: enable --now left the servers running the old
# config since before the update, so pushed options (the
# tunnel-gateway DNS for the panel) never reached clients. A restart
# drops current OpenVPN sessions; they reconnect on new config.
systemctl restart openvpn-server@server-tcp openvpn-server@server-udp
systemctl restart vps-autoscript-openvpn-dns
# The UDP gateway for the same old-code reason, and the tc oneshot
# because RemainAfterExit means enable --now never reruns it -- without
# this a rerun would keep the old qdisc until the next reboot. A failed
# tc unit is named by the verification below instead of killing the
# install here with no summary; the no-limit fq path cannot fail it.
systemctl restart vps-autoscript-udpgw@7100 vps-autoscript-udpgw@7200 vps-autoscript-udpgw@7300
systemctl restart vps-autoscript-tc || true
systemctl enable danted vps-autoscript-proxy
systemctl restart danted vps-autoscript-proxy
# Hysteria2 and the multiplexer always, now that the certificate, the
# rendered config and udp53.json all exist. Restarted as well as enabled:
# on a rerun enable --now leaves an already-running daemon on the old
# binary and config. DNSTT only when the menu has configured it; with no
# env file it is switched off rather than left enabled over a condition
# that will never be met.
systemctl enable --now vps-autoscript-hysteria vps-autoscript-udp53
systemctl restart vps-autoscript-hysteria vps-autoscript-udp53
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    systemctl enable --now vps-autoscript-dnstt
    systemctl restart vps-autoscript-dnstt
else
    systemctl disable --now vps-autoscript-dnstt >/dev/null 2>&1 || true
fi
sleep 2  # Type=simple again: a daemon that exits at once still returns 0
for svc in vps-autoscript-hysteria vps-autoscript-udp53; do
    systemctl is-active --quiet "$svc" \
        || die "$svc died on start; see: journalctl -u $svc"
done
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    systemctl is-active --quiet vps-autoscript-dnstt \
        || die "vps-autoscript-dnstt died on start; see: journalctl -u vps-autoscript-dnstt"
fi

# Telegram bot: never enabled here (no token), but a bot already running
# must pick up the new code -- it once kept serving the pre-update DNSTT
# screen for hours because nothing restarted it. try-restart is a no-op
# when it is off.
systemctl try-restart vps-autoscript-telegram || true

# --- vnstat (distro package, current syntax) and fail2ban -------------------
systemctl enable --now vnstat
# ignoreip is explicit, not assumed: the live box ignored nothing at
# all, and every DNSTT login arrives from 127.0.0.1, so five failed
# tunnel passwords would ban the whole DNS tunnel for an hour. Public
# SSH guessing is still banned exactly as before.
cat > /etc/fail2ban/jail.d/vps-autoscript.local <<'EOF'
[sshd]
enabled = true
backend = systemd
port = 22,2222,2223
ignoreip = 127.0.0.1/8 ::1
maxretry = 5
bantime = 1h
findtime = 10m
EOF
systemctl enable --now fail2ban
systemctl restart fail2ban

# --- Verify everything before claiming success ------------------------------
# Debian 13: polkit is pulled in during apt and dbus tries to start
# it before the polkitd user exists, leaving one failed unit that
# starts fine afterwards (seen on every Debian 13 fresh install).
# Clear that specific stale failure; a real polkit problem still
# shows because the restart would fail again.
if systemctl is-failed --quiet polkit.service 2>/dev/null; then
    systemctl reset-failed polkit.service 2>/dev/null || true
    systemctl start polkit.service 2>/dev/null || true
fi
step "Verifying configurations, services and ports"
FAILED=0
check_cmd() {
    local what="$1"; shift
    local out
    if out="$("$@" 2>&1)"; then
        printf '  ok      %s\n' "$what"
    else
        printf '  FAILED  %s\n' "$what"; FAILED=1
        # The reason belongs in the log, not swallowed: a bare FAILED
        # with no cause is undebuggable after the fact.
        [[ -n "$out" ]] && printf '%s\n' "$out" | sed 's/^/          /'
    fi
}
# UFW status can transiently fail while fail2ban/UFW settle right
# after enable (seen live on Ubuntu 20.04: verify failed once at
# install, passed immediately after). Retry briefly before failing.
ports_verify_retry() {
    local i
    for i in 1 2 3 4 5; do
        "$LIB_DIR/manage.py" ports verify && return 0
        sleep 2
    done
    return 1
}
# The saved policy, not an assumed one: active, incoming allow or
# deny as ports.json says, outgoing allow, IPv6, forwarding.
check_cmd "UFW ports setting applied (TCP + UDP)" \
    ports_verify_retry
check_cmd "haproxy config" haproxy -c -f /etc/haproxy/haproxy.cfg
check_cmd "nginx config" nginx -t
check_cmd "sshd config" sshd -t
if [[ -n "$DANTE_PKG" ]]; then
    check_cmd "danted config" danted -V -f /etc/danted.conf
else
    check_cmd "socks5 proxy" python3 -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec")' "$LIB_DIR/socks5_proxy.py"
fi
if [[ -x /usr/local/bin/xray && "$(sha256_of /usr/local/bin/xray)" == "$XRAY_BIN_SHA256" ]]; then
    printf '  ok      Xray %s binary, pinned hash\n' "$XRAY_VERSION"
else
    printf '  FAILED  Xray binary missing or not the pinned %s\n' "$XRAY_VERSION"; FAILED=1
fi
if [[ -s /usr/local/etc/xray/config.json ]]; then
    check_cmd "xray config" /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json
else
    printf '  FAILED  xray config missing\n'; FAILED=1
fi
for tls_file in fullchain.pem privkey.pem haproxy.pem; do
    if [[ -s "$TLS_DIR/$tls_file" ]]; then
        printf '  ok      TLS %s\n' "$tls_file"
    else
        printf '  FAILED  TLS %s missing/empty\n' "$tls_file"; FAILED=1
    fi
done

for download in client-tcp.ovpn client-udp.ovpn index.html; do
    if [[ -s "$STATE_DIR/clients/$download" ]]; then
        printf '  ok      OpenVPN download %s\n' "$download"
    else
        printf '  FAILED  OpenVPN download %s missing/empty\n' "$download"; FAILED=1
    fi
done

# In socket mode ssh.service may be inactive until the first login;
# ssh.socket is the unit that must be up (the port checks below prove
# 22/2222/2223 either way).
if [[ $SSH_SOCKET -eq 1 ]]; then SSH_UNIT=ssh.socket; else SSH_UNIT=ssh; fi
if systemctl is-active --quiet "$SSH_UNIT"; then
    printf '  ok      %s\n' "$SSH_UNIT"
else
    printf '  FAILED  %s\n' "$SSH_UNIT"; FAILED=1
fi
for svc in dropbear haproxy nginx xray ssh-ws ovpn-ws \
           vps-autoscript-ssh-payload \
           vps-autoscript-stunnel vps-autoscript-udpgw@7100 \
           vps-autoscript-udpgw@7200 vps-autoscript-udpgw@7300 \
           vps-autoscript-nat vps-autoscript-tc \
           openvpn-server@server-tcp openvpn-server@server-udp \
           vps-autoscript-openvpn-dns \
           danted vps-autoscript-proxy vnstat fail2ban chrony haveged cron \
           vps-autoscript-hysteria vps-autoscript-udp53 \
           vps-autoscript-enforce.timer vps-autoscript-session-watch \
           vps-autoscript-prune.timer vps-autoscript-autobackup.timer; do
    if systemctl is-active --quiet "$svc"; then
        printf '  ok      %s\n' "$svc"
    else
        printf '  FAILED  %s\n' "$svc"; FAILED=1
    fi
done

check_port() {   # proto port [loopback]
    local proto="$1" port="$2" where="${3:-}" flags="-tln" pattern
    [[ "$proto" == "udp" ]] && flags="-uln"
    pattern="[:.]${port}$"
    [[ "$where" == "loopback" ]] && pattern="^127\\.0\\.0\\.1:${port}$"
    if ss "$flags" | awk '{print $4}' | grep -E "$pattern" >/dev/null; then
        printf '  ok      %s/%s listening%s\n' "$port" "$proto" \
            "${where:+ on loopback}"
    else
        printf '  FAILED  %s/%s not listening%s\n' "$port" "$proto" \
            "${where:+ on loopback}"; FAILED=1
    fi
}
for port in "${PUBLIC_TCP[@]}"; do check_port tcp "$port"; done
for port in "${PUBLIC_UDP[@]}"; do
    # 53 is checked by address below: systemd-resolved's 127.0.0.53:53
    # would make a bare port check pass with the multiplexer dead.
    [[ "$port" == "53" ]] || check_port udp "$port"
done
if ss -uln | awk '{print $4}' | grep -Fx "$MUX_IPV4:53" >/dev/null; then
    printf '  ok      53/udp multiplexer on %s\n' "$MUX_IPV4"
else
    printf '  FAILED  53/udp multiplexer not listening on %s\n' "$MUX_IPV4"
    FAILED=1
fi
for port in 7100 7200 7300 10001 10002 10003 10004 10005 10006 10007 10008 \
            10012 10014 10015 10016 10020 10021 10080 10085; do
    check_port tcp "$port" loopback
done
# 10014 above is Hysteria2's traffic-stats API: loopback only, and the
# quota/device-limit enforcer is blind without it. The hopping range has
# no socket, so the NAT table is the only honest place to look for it.
check_cmd "Hysteria2 hopping redirect 20000-30000 -> 443" \
    iptables -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL \
        --dport 20000:30000 -j REDIRECT --to-ports 443
if [[ -x "$LIB_DIR/hysteria" && "$(sha256_of "$LIB_DIR/hysteria")" == "$HYSTERIA_SHA256" ]]; then
    printf '  ok      Hysteria2 %s binary, pinned hash\n' "$HYSTERIA_VERSION"
else
    printf '  FAILED  Hysteria2 binary missing or not the pinned %s\n' "$HYSTERIA_VERSION"
    FAILED=1
fi
for dnstt_part in dnstt-server dnstt-client; do
    if [[ -x "$LIB_DIR/$dnstt_part" ]]; then
        printf '  ok      %s binary\n' "$dnstt_part"
    else
        printf '  FAILED  %s binary missing\n' "$dnstt_part"; FAILED=1
    fi
done
# Warn, never FAILED: the download above is allowed to fail without
# taking the stack with it, and the first test retries it.
if [[ -x "$LIB_DIR/speedtest" && "$(sha256_of "$LIB_DIR/speedtest")" == "$SPEEDTEST_BIN_SHA256" ]]; then
    printf '  ok      Ookla Speedtest %s binary, pinned hash\n' "$SPEEDTEST_VERSION"
else
    printf '  warn    Ookla Speedtest not installed (see the warning above); the first speed test will retry the download\n'
fi
# DNSTT is required only once it has been configured; unconfigured is a
# normal fresh install, and claiming otherwise would fail every one.
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    if systemctl is-active --quiet vps-autoscript-dnstt; then
        printf '  ok      vps-autoscript-dnstt\n'
    else
        printf '  FAILED  vps-autoscript-dnstt\n'; FAILED=1
    fi
    check_port udp 10053 loopback
else
    printf '  ok      DNSTT not set up yet (menu dnstt setup)\n'
fi
[[ $FAILED -eq 0 ]] || die "verification failed above; the install is NOT complete. See: systemctl --failed, and $LOG_FILE"
write_version_marker

step "Install complete and verified"
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    DNSTT_SUMMARY="configured; details and public key: menu dnstt status"
else
    DNSTT_SUMMARY="off; the binary is installed and Hysteria2 on UDP 53
               already works without it. To add it, create
                 A   tns.$DOMAIN  ->  $SERVER_IPV4
                 NS  t.$DOMAIN    ->  tns.$DOMAIN
               then run: menu dnstt setup"
fi
cat <<EOF
Version:       © TECHCLIN · $SCRIPT_DISPLAY_NAME [ v$SCRIPT_VERSION ]  ($SCRIPT_EDITION)
Domain:        $DOMAIN  ($SERVER_IPV4)
Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss
Xray WS plain: 80, 8080, 8880          same paths
Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc
Shadowsocks:   8388 TCP/UDP direct, and /ss above
SSH payload:   ANY payload on every HAProxy port -- any method, path,
               Host/SNI, headers or number of pipelined blocks gets one
               101 and Dropbear SSH. Only /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME and the download path are reserved.
               On 80/443 a first line exactly PRI * HTTP/2.0 is
               gRPC, not SSH.
SSH-WS:        /ssh-ws on every HAProxy port (real WebSocket framing)
OpenVPN-WS:    /ovpn-ws on every HAProxy port
OpenSSH:       22, 2222, 2223
Dropbear:      109, 143
SSH-SSL:       445, 777 (stunnel to Dropbear)
SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, tunnel accounts only
SOCKS4:        1081, userid username:password
HTTP proxy:    3128, same username/password (APN/browser)
OpenVPN:       TCP/UDP 1194
UDP gateway:   127.0.0.1:7100, 7200, 7300 (through the SSH tunnel)
Hysteria2:     UDP 443 direct, UDP 20000-30000 port hopping, and
               UDP 53 through the multiplexer -- all at once. Any SNI
               is accepted; keep Allow Insecure ON in the client.
               No account is seeded: menu add-hysteria NAME DAYS
DNSTT:         $DNSTT_SUMMARY
SlowDNS:       iodine is retired; UDP 53 is the multiplexer above
Telegram bot:  off until a token is set in the menu
Auto reboot:   $AUTO_REBOOT_SUMMARY
Downloads:     https://$DOMAIN/clients-$DOWNLOAD_TOKEN/client-tcp.ovpn
               https://$DOMAIN/clients-$DOWNLOAD_TOKEN/client-udp.ovpn
               (token kept in $STATE_DIR/download-token; treat the
               URLs above as secrets, they are in $LOG_FILE)
Manage:        menu
Log:           $LOG_FILE

Seeded Xray admin accounts (delete or replace them):
EOF
"$LIB_DIR/manage.py" list --brief 2>/dev/null || "$LIB_DIR/manage.py" list
