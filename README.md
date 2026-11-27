# GOST Tunnel Manager — v2.0.0-perf

Anti-DPI tunnel manager for **GOST v2.12.0**: port forwarding between an Iranian
server and a foreign (Kharej) server, with **IPv4 + IPv6 + domain** support,
tuned KCP, kernel tuning (BBR) and a smart watchdog.

> فارسی: توضیح کامل فارسی در [README.v2.fa.md](README.v2.fa.md)

---

## Install (on **both** servers, as root)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/jayni7878/gost-manager/main/Gost-Manager.sh)
```

Then just run:

```bash
gost-manager
```

The script installs itself as `/usr/local/bin/gost-manager` and downloads the
GOST v2.12.0 binary automatically.

---

## What it does better than v1.3.0

| Area | Change |
|---|---|
| **Speed / stability** | Kernel tuning (`BBR` + `fq` + 32 MB socket buffers), real per-tunnel **KCP JSON config** (gost v2 ignores KCP options in the URL), relay `nodelay`, dial `timeout`, ws `rbuf/wbuf`, mux `ping`, quic keepalive |
| **IPv6** | Dual-stack / IPv4-only / IPv6-only listeners, bracketed IPv6 addresses, IPv6 forward targets, `ip6tables` rules, SAN with public IPv6 |
| **Domain** | SNI/Host handling, certificates with proper SAN, Let's Encrypt reuse with auto-restart hook, optional strict verification (`secure=true`) |
| **Resilience** | Multi-address failover (`ip=…&strategy=round&max_fails=2&fail_timeout=30s`) — if one IP/IPv6/domain dies, the tunnel keeps working with **no restart** |
| **Watchdog** | systemd timer, 3-strike counter, 5-minute cooldown, max 4 restarts/hour (the old cron watchdog restarted tunnels every 2 minutes) |
| **Security** | real `user:pass` authentication (the old `?key=` parameter was silently ignored), per-tunnel certs, `0600` state files, SOCKS5 bound to `127.0.0.1` by default |
| **Usability** | One-paste `GM1:…` config token from server → client: no more protocol/port/password mismatches |

Profiles: `relay+tls`, `relay+mtls`, `relay+otls`, `relay+ftcp`, `relay+obfs4`,
`relay+wss/mwss/ws/mws`, `relay+h2`, `relay+h2c`, `relay+quic`, `relay+ohttp`,
`relay+kcp` (fast3/fast2/normal/manual/fake-TCP), `forward+ssh`,
`ss`, `ss+tls`, `ss+ws`, `socks5+tls`, `socks5+kcp`.

> Removed on purpose: the old “gRPC” profiles (GOST v2 has no gRPC transport),
> `KCP+obfs4`, `relay+http2` and `SSU` — none of them can work with GOST v2.

---

## Quick start (3 minutes)

**Foreign server**

```bash
gost-manager # [7] Network tuning -> [2] Configure SERVER tunnel
```
Pick profile `12` (Relay + multiplex WSS) or `7` (Relay + TLS), port `8443`,
address family `1` (dual stack), accept the generated password, certificate
`1` (stealth). Copy the `GM1:…` token at the end.

**Iranian server**

```bash
gost-manager # [7] Network tuning -> [1] Configure CLIENT tunnel -> [1] Import token
```
Paste the token, enter the ports to forward (e.g. `443,2083`), done.

---

## Files

```
Gost-Manager.sh the manager (this is the only required file)
README.md this page
README.v2.fa.md full Persian documentation (bugs fixed, IPv6/domain guide, troubleshooting)
```

## Credits

Based on [behzadea12/Gost-Tunnel-Manager](https://github.com/behzadea12/Gost-Tunnel-Manager)
(v1.3.0) and [ginuerzh/gost](https://github.com/ginuerzh/gost).
