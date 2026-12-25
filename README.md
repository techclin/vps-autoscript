# © TECHCLIN · VPS-AUTOSCRIPT

`vps-autoscript` — the terminal + Telegram edition, no web panel.

A full tunnel server for **Ubuntu 20.04, 22.04, 24.04 or 26.04, or Debian 10, 11, 12 or 13 (x86_64)** — Xray,
SSH, Hysteria2, DNSTT and OpenVPN, all managed from one simple menu.

This is the **main repo**. No script password, no licence check, and all the
code is here so you can read it before you run it.

**Other editions** — install only one per VPS, they use the same ports and files:

- [UNIFIED VPS](https://github.com/techclin/unified-vps-panel) (`unified-vps-panel`) — this, plus a web panel
- [UNIFIED VPS GLOBAL](https://github.com/techclin/unified-vps-panel-multi-language) (`unified-vps-panel-multi-language`) — the web-panel edition, in 14 languages

## Features

- **Xray** — VMess, VLESS, Trojan and Shadowsocks. WebSocket (TLS and
  non-TLS), gRPC on 443, 80 and 2053, and Shadowsocks direct on 8388.
- **SSH** — OpenSSH, Dropbear, SSH-WebSocket, SSH-SSL, and **any payload**:
  any method, any path, any Host, one request or many pipelined together
  (DarkTunnel, HTTP Injector, HTTP Custom style).
- **Hysteria2** — UDP 443, UDP 53, and port hopping 20000–30000, all at
  once. Any SNI works; Allow Insecure is ON in every link.
- **DNSTT** — real DNS tunnel to OpenSSH, sharing UDP 53 with Hysteria2.
  (SSH-WS stays on Dropbear.)
  Needs two DNS records (below).
- **OpenVPN** — TCP and UDP 1194, with `.ovpn` download links. Plus UDP
  gateway (udpgw), SOCKS4, SOCKS5 and HTTP proxy.
- **Accounts** — you choose the username and password. Quota, IP/device
  limits, expiry, trial accounts, online users. SSH GB quota is real
  per-session traffic, enforced within about a second; raising a maxed
  account's quota or renewing an expired one switches it back on.
- **Banner Message** — coloured SSH welcome/rules banner, HTML for tunnel
  apps and plain text for terminal SSH. View, edit, reset, enable or disable.
- **Auto Reboot** — off by default: every 6, 12 or 24 hours, or every
  30 days, with timezone, next reboot and countdown.
- **Tools** — backup and restore, change domain, fix cert, bandwidth,
  ports, restart, update, uninstall, and the **official Speedtest.net by
  Ookla** test with the real result URL. Ookla's CLI is proprietary
  (downloaded from Ookla, not in this repo); running a test accepts
  Ookla's licence and GDPR terms.
- Free Let's Encrypt certificate, renewed automatically. BBR, fail2ban,
  vnStat is set up for you, and **all ports are open by default,
  TCP and UDP** — another app you install just works. The **Ports**
  menu can close them again.

## What you need

- A fresh VPS with **Ubuntu 20.04, 22.04, 24.04 or 26.04, or Debian 10, 11, 12 or 13, x86_64**
- Root access
- A domain already pointed to the VPS IP (an `A` record)

## Screenshots

Terminal menu and Telegram panel (domain and IP blurred):

| Terminal menu | Telegram panel |
|---|---|
| ![Terminal menu](docs/images/terminal-menu.svg) | ![Telegram panel](docs/images/telegram-panel.svg) |

## Install

Copy, paste, done. Nothing to edit — the installer asks for your domain:

```bash
apt-get update -y && apt-get install -y wget && wget -O install.sh https://raw.githubusercontent.com/techclin/vps-autoscript/main/install.sh && chmod +x install.sh && ./install.sh
```

Rerunning the installer is safe: it keeps your packages, accounts and settings.

**Versions and updates** — a verified install records its version
(`menu version`). **System & Tools → Update script**, in the terminal or
Telegram, checks the released versions and can update, repair/reinstall
the same release, or roll back to a previous one — always the exact
release commit, hash-verified, with a backup first. Rollback reruns the
older installer keeping accounts and settings; it is not a snapshot, and
OS packages are not downgraded. See [CHANGELOG.md](CHANGELOG.md).

## Manage it

Type `menu`. Every protocol has its own submenu: create, trial, renew,
delete, check login, member list, quota and limits, lock, kick, expired
accounts. A green dot means the service is running *and* its ports are
listening; amber is partly up, red is down.

There is also an optional **Telegram panel** (admins only) — buttons, not
commands: dashboard, every protocol, accounts, online users, status,
backup and **all 19 System & Tools options in terminal order**, from
service status and Speedtest to change domain, update and uninstall.
SlowDNS shows its real status and the same refusal as the terminal where
UDP 53 belongs to Hysteria2/DNSTT. Set the panel up from the menu.

## Ports

| Service | Ports |
|---|---|
| TLS (Xray WS, SSH payload/WS) | 443, 8443, 2096, 2087 |
| Non-TLS (Xray WS, SSH payload/WS) | 80, 8080, 8880 |
| Xray gRPC | 443 (TLS), 80 (plain, no TLS), 2053 (TLS) |
| Shadowsocks direct | 8388 TCP/UDP |
| OpenSSH | 22, 2222, 2223 |
| Dropbear | 109, 143 |
| SSH-SSL | 445, 777 |
| OpenVPN | 1194 TCP/UDP |
| UDP gateway | 7100, 7200, 7300 (in the tunnel) |
| SOCKS5 | 1080 TCP+UDP |
| SOCKS4 | 1081 (userid: username:password) |
| HTTP proxy | 3128 (APN/browser) |
| Hysteria2 | UDP 443, UDP 53, UDP 20000–30000 (hopping) |
| DNSTT | UDP 53 (shared with Hysteria2) |

These are the ports this script uses. By default every port is open,
so another app on a free port is reachable without touching UFW.
**System & Tools → 3. Ports** (terminal or Telegram) can close all
ports not used by the script, open them all again, or open/close one
specific port. The menu controls incoming TCP + UDP together;
outgoing always stays open, or tunnels and updates would break. Your
choice is saved and updates keep it. Script ports always stay open
and cannot be changed there.

Plain warning: with all ports open, an app that listens on a public
address is on the internet — give it a strong password. fail2ban
stays on, internal services stay on loopback, incoming UDP
20000–30000 goes to Hysteria2, your own extra UFW or iptables rules
can still override the menu's default, and a firewall in your
provider's panel can still block ports.

Xray paths: `/vmess`, `/vless`, `/trojan`, `/ss`. SSH-WS: `/ssh-ws`.
OpenVPN-WS: `/ovpn-ws`. Any other payload goes to SSH — with one
exception: on 80/443, a first line exactly `PRI * HTTP/2.0` (the
HTTP/2 preface) is gRPC, not SSH. gRPC links are port-specific
(443/80/2053 only); WS links still answer on every TLS/plain port.

## DNSTT setup

DNSTT is off until you add two DNS records. For `vpn.example.com`:

```text
A    tns.vpn.example.com  ->  your VPS IP
NS   t.vpn.example.com    ->  tns.vpn.example.com
```

No AAAA record, and nothing else under `t.vpn.example.com`. Then `menu` →
**DNSTT** → Setup / reconfigure, or **Setup DNSTT** in Telegram.
Hysteria2 on UDP 53 works without these records.

**DNSTT MTU** defaults to **1231**, because it works with resolvers that
advertise 1231. 1232 carries 1 byte more per response, but queries from
those resolvers are rejected; 1024 and 512 are slower compatibility
fallbacks. Change it in the DNSTT menu if you want — clients need no
matching setting, and an MTU you saved explicitly is never overridden.
A short `t.` domain helps upload, and using several resolvers at once is
a phone-app setting, not a server one.

## Good to know

- **Use strong passwords.** SSH is reachable on 443 and 80, so scanners
  will find it. Delete or replace the seeded `admin` Xray accounts.
- **Allow Insecure is ON** in Hysteria2 links, so the client does not check
  the certificate. That is what makes any SNI work.
- **Many IPs, one phone.** CGNAT mobile networks give one phone many IPs, so
  Check login can show several IPs even with a limit of 1. The limit only
  acts when different networks use the account at the same time.
- **QUIC block (optional, off by default)** can block QUIC inside Xray only,
  forcing YouTube and similar apps to TCP. Hysteria2, DNS, calls and games
  are not affected.
- **SSH quota** counts SSH (including payload, WS, SSL and DNSTT),
  OpenVPN and SOCKS5 traffic on the same account.
- A carrier can still block UDP or check that port 53 is real DNS. DNSTT is
  actually DNS — and slow, like all DNS tunnels.

## Contact and support

- **Questions, test reports and help:** [Telegram group](https://t.me/+KfbiD7eYYME5Y2Y0)

- **Free forever.** If it saved you money, a tip helps keep it maintained:

  - **Binance ID:** `383887370`
  - **Plasma:** `@clin`

- A star ⭐ and a test report help just as much.

## Licence

Copyright (C) 2026 techclin. GPLv3, see [LICENSE](LICENSE): use it, change
it, share it, but your version must stay open source under the same licence.

Upstream tools keep their own licences: Hysteria2 is MIT, DNSTT is CC0, Xray
and the OS packages are under their own licences. The Ookla Speedtest
CLI is proprietary, downloaded from Ookla at install time (pinned by hash),
never bundled in this repo.

Dropbear version: SSH menu → Dropbear version (or `menu dropbear-version`). 2019.78 is the default (more stable in our tests), then Older versions and Newer versions grouped, with Latest (system) selectable; 2019.78 is old, has no ed25519 host key and misses later security fixes.
