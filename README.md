# caddy.sh

Automatic HTTPS reverse proxy and Layer 4 router for **3x-ui / Xray**, powered by **Caddy**.

## Quick Start

```bash
curl -fsSL https://raw.githubusercontent.com/Kabut27/caddy/main/caddy.sh -o caddy.sh
sudo bash caddy.sh
```

Re-run `sudo bash caddy.sh` anytime to open the interactive menu (add/remove routes, toggle REALITY or Mixed L4, check live health, upgrade Caddy, restore backups, or uninstall).

## Traffic Flow

```text
:80  ──► Redirect to HTTPS (or optional plain HTTP catch-all)
:443 ──► Caddy (TLS / Layer 4)
         ├── REALITY SNI(s)   ──► 127.0.0.1:REALITY_PORT (VLESS + Vision)
         ├── SOCKS5 / HTTP    ──► 127.0.0.1:MIXED_PORT   (optional L4 proxy)
         ├── ws / httpupgrade ──► http://127.0.0.1:PORT  (no buffering)
         ├── grpc / xhttp     ──► h2c://127.0.0.1:PORT   (HTTP/2 cleartext)
         ├── panel / sub / bot──► http://127.0.0.1:PORT
         ├── custom.d/*.caddy ──► Preserved external routes (webhooks/apps)
         └── Browsers         ──► Optional camouflage website
```

## Features

- **Automatic SSL & Wildcard Certs:** Automatic TLS issuance and renewal, with optional `*.example.com` wildcard certificates via Cloudflare DNS API.
- **Flexible Routing:** Route by path (`/ws`, `/panel`, `/webhook/...`) or subdomain (`panel.example.com`) across WebSocket, HTTPUpgrade, gRPC, XHTTP/SplitHTTP, and standard HTTP backends.
- **Custom SNI / Host & Plain HTTP:** Accepts custom client SNI/Host headers via `fallback_sni` + catch-all site, with optional plain HTTP support on port `80`.
- **Optional Layer 4 on `:443` (`caddy-l4`):** Share port `443` with VLESS REALITY (automatic subdomain SNI routing + optional PROXY protocol v2) and/or SOCKS5/HTTP/Mixed proxies.
- **Real Client IP:** Forwards `X-Real-IP` and `X-Forwarded-For` headers to upstream backends.
- **Preserved Custom Snippets:** Drop extra `.caddy` files into `/etc/caddy/custom.d/` so re-running the script never overwrites external routes.
- **Camouflage Site:** Serves a static fallback page to normal browsers while routing proxy traffic to Xray.
- **Safe Operations:** Pre-flight Cloudflare token and port collision checks, automatic `caddy validate` before apply, versioned backups with automatic rollback, auto-swap for low-RAM `xcaddy` builds, and clean uninstall.

## CLI Commands

| Command | Description |
| --- | --- |
| `sudo bash caddy.sh` | Launch installer or interactive management menu |
| `sudo bash caddy.sh status` | Show Caddy status, SSL days left, and live port checks |
| `sudo bash caddy.sh logs` | Follow live Caddy systemd logs |
| `sudo bash caddy.sh reload` | Validate Caddyfile and reload Caddy |
| `sudo bash caddy.sh upgrade-caddy` | Rebuild/upgrade Caddy binary while keeping routes |
| `sudo bash caddy.sh update` | Self-update `caddy.sh` from GitHub |
| `sudo bash caddy.sh version` | Print installed script version |

## 3x-ui Quick Notes

- **WS / HTTPUpgrade / gRPC / XHTTP:** Set inbound Listen to `127.0.0.1`, Security to `none`, and match the route path (for gRPC, `serviceName` is the path without `/`).
- **REALITY:** Set inbound Listen to `127.0.0.1`, TCP (RAW), Security `reality`, flow `xtls-rprx-vision`, and list the exact `serverNames` in 3x-ui. Enable `acceptProxyProtocol` only if enabled in `caddy.sh`.
- **Panel / Subscriptions / Webhooks:** Bind to `127.0.0.1` without its own TLS certificate and add its path or subdomain as transport type `5` (`http`).

## Requirements

- Debian or Ubuntu (`apt`) with Bash 4.4+
- Root (`sudo`) access
- Domain pointing to the server (plus a Cloudflare `Zone:DNS:Edit` API token for wildcard SSL)
- Ports `80` and `443` open
