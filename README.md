# NPS Rebuild

[![CI](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/ci.yml/badge.svg)](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/ci.yml)
[![Release](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/release.yml/badge.svg)](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/Ning0v0/NPS_Rebuild)](https://github.com/Ning0v0/NPS_Rebuild/releases)
[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go)](https://go.dev/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[English](README.md) | [繁體/簡體中文](README_zh.md)

**NPS Rebuild** is an actively maintained, modernized, and security-hardened fork of the unmaintained [`ehang-io/nps`](https://github.com/ehang-io/nps) intranet penetration and reverse proxy server. It preserves **full wire compatibility with existing `npc 0.26.x` clients** (`Core version: 0.26.0`) while updating the toolchain, web framework, multiplexer, security model, and observability stack.

![NPS Web Dashboard](image/web.png)

---

## Why NPS Rebuild?

Compared to the final upstream `v0.26.10` release (2021), **NPS Rebuild** (`v0.27.x`) delivers:

- **Modern Go & Dependencies**: Built on Go `1.27+`, [`beego/v2`](https://github.com/beego/beego) (`v2.3.10`), [`xtaci/kcp-go/v5`](https://github.com/xtaci/kcp-go), and [`fyne.io/fyne/v2`](https://fyne.io/fyne) (`v2.8.3`), with `govulncheck` reporting **0 known vulnerabilities**.
- **Internalized & Hardened Multiplexer (`lib/mux`)**: Replaced the unmaintained `ehang.io/nps-mux` dependency—eliminating file-descriptor leaks, unsafe lock-free queue races, zero-length frame DoS, deadline stalls, and bandwidth calculation overflows.
- **Rewritten HTTP/HTTPS Reverse Proxy**: Built on Go's `net/http/httputil.ReverseProxy` with SSE/WebSocket streaming, CRLF header sanitization, deterministic exact-host-over-wildcard routing, and cookie/method/wildcard-isolated TTL caching.
- **Comprehensive Security Hardening**:
  - Bcrypt password hashing, session ID rotation on login, CSRF tokens on all state-changing endpoints (including logout), strict `Content-Security-Policy` & security headers, and `bootstrap-table` `1.22.6` + jQuery `3.7.1` + Bootstrap `4.6.2` + Popper `1.16.1` XSS-hardened templates.
  - Multi-user RBAC isolation, tunnel mode/port/wildcard allowlist validation, and protection against empty-password `secret`/`p2p` cross-tenant bypasses and config-mode client hijacking.
  - IP-based rate limiting for Web login, registration, `/auth/getauthkey`, bridge vkey verification, and `WORK_SECRET` brute-force attempts (with configurable `trusted_proxies` support).
  - Optional strict CA-verified TLS for `crypt=true` tunnels (`bridge_tls_cert_file`/`bridge_tls_key_file` on `nps`, `-tls_ca`/`-tls_server_name` on `npc`).
  - Optional HMAC-SHA256 API authentication (`X-NPS-Signature`, `X-NPS-Timestamp`, `X-NPS-Nonce`, `X-NPS-Body-SHA256`) alongside legacy MD5 `auth_key` compatibility.
  - Fail-closed SHA-256 verified self-updater (`nps update` / `npc update`) using a pure-stdlib tar-slip/symlink-safe extractor.
- **Operations & Observability**:
  - Graceful shutdown (`SIGTERM`/`SIGINT`), `SIGUSR1` live config reload (`allow_ports`), `/healthz` readiness probe, Prometheus `/metrics` endpoint, standard JSON array DB files (auto-migrating legacy `\n*#*` flat files), and race-tested E2E coverage (`go test -race`).

---

## Features & Proxy Modes

- **Protocols**: `tcp`, `udp`, `http`/`https` domain reverse proxy (SNI passthrough or TLS termination with multi-cert SNI), `httpProxy`, `socks5` (TCP + UDP ASSOCIATE), `secret` (relay), `p2p` (NAT traversal with relay fallback), and `file` (local static server).
- **Port Multiplexing (`lib/pmux`)**: Share a single port across bridge control traffic, HTTP proxy, HTTPS proxy, and the Web UI.
- **Traffic & Access Controls**: Per-client bandwidth rate limiting, monthly/total flow quotas, max concurrent connections, max tunnels, basic auth, custom request headers/host rewrite, and TCP/HTTP health checks.
- **Cross-Platform**: Prebuilt `nps` server and `npc` client archives for Linux (`amd64`, `386`, `arm64`, `arm`, `arm_v5/v6/v7`, `mips`, `mipsle`, `mips64`, `mips64le`), Windows (`amd64`, `386`, `arm64`), macOS (`amd64`, `arm64`), FreeBSD (`amd64`, `386`, `arm`, `arm64`), C shared library SDK (`npc_sdk.tar.gz`), and multi-arch Docker images.

---

## Quick Start

### 1. Download Release Archives

Download the server (`nps`) and client (`npc`) archives for your OS/architecture from [GitHub Releases](https://github.com/Ning0v0/NPS_Rebuild/releases), along with `checksums.txt` to verify SHA-256 digests:

```bash
sha256sum -c checksums.txt --ignore-missing
```

### 2. Run the Server (`nps`)

```bash
tar -xzf linux_amd64_server.tar.gz

# Optional: install as a system service (/etc/nps on Linux/macOS, C:\Program Files\nps on Windows)
sudo ./nps install
sudo nps start

# Or run directly in foreground
./nps
```

Default ports in `conf/nps.conf`:
- `80` / `443`: HTTP / HTTPS reverse proxy
- `8024`: Bridge port for `npc` client connections
- `8080`: Web management UI (`https://<server-ip>:8080`, HTTPS mandatory; unencrypted HTTP login/API requests are rejected with `426`, HTTP `GET` redirects `307` to HTTPS; loopback `/healthz` probes remain accessible for local container liveness checks)

> **Production Security Checklist (`conf/nps.conf`)**:
> 1. Change `web_username` and `web_password` from the sample `admin` / `123` defaults (via `Change Password` in the admin Web UI or by placing a bcrypt hash in `conf/nps.conf`).
> 2. Leave `public_vkey` disabled (commented out by default) unless required, and set a custom 16-byte `auth_crypt_key` / strong `auth_key` if using the Web API.
> 3. On first startup, `nps` auto-generates a unique self-signed ECDSA certificate at `web_cert_file` / `web_key_file` (`conf/web.pem` & `conf/web.key`). Replace it with a trusted certificate (or set `web_open_ssl=false` with `trusted_proxies` behind Nginx/Cloudflare) and set `web_host` / `web_allowed_hosts` to lock down HTTPS redirect targets.
> 4. For `crypt=true` tunnels over untrusted networks, configure `bridge_tls_cert_file` & `bridge_tls_key_file` on `nps` and `-tls_ca` & `-tls_server_name` (or `tls_ca` / `tls_server_name` in `npc.conf`) on `npc`. *(Note: for `npc 0.26.x` wire compatibility, the bridge control handshake, SOCKS5 UDP `udp5` frames, `file` mode, `p2p` transport, and `secret` visitor-to-server hops remain unencrypted).*

### 3. Connect a Client (`npc`)

```bash
# Command-line vkey mode (copy the exact command from the Web UI client details)
./npc -server=<server-ip>:8024 -vkey=<client-vkey> -type=tcp

# With strict server TLS verification (recommended when bridge_tls_cert_file is set)
./npc -server=<server-ip>:8024 -vkey=<client-vkey> -type=tcp -tls_ca=/path/to/ca.pem -tls_server_name=nps.example.com

# Or configuration-file mode
./npc -config=conf/npc.conf
```

### 4. Docker / GHCR

Multi-architecture images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry:

```bash
# Server (mount your customized conf/ directory to /conf)
docker run -d --name nps --restart unless-stopped --net=host \
  -v $(pwd)/conf:/conf \
  ghcr.io/ning0v0/nps-rebuild:latest

# Client (runs as non-root UID 65532)
docker run -d --name npc --restart unless-stopped \
  ghcr.io/ning0v0/npc-rebuild:latest \
  -server=<server-ip>:8024 -vkey=<client-vkey> -type=tcp
```

---

## Monitoring & API Authentication

### Health & Prometheus Metrics
- `GET /healthz`: Returns `{"status":"ok"}` to unauthenticated probes (loopback plain-HTTP allowed for container healthchecks) and full telemetry (`version`, `clients_total`, `clients_online`, `tunnels_total`, `tunnels_running`, `hosts_total`) when authenticated.
- `GET /metrics`: Prometheus text metrics. Accessible openly when `metrics_enabled=true` in `conf/nps.conf`, or when authenticated as an admin session / API key.

### HMAC-SHA256 Web API Headers
API requests use HMAC-SHA256 headers by default (legacy MD5 `auth_key` is disabled unless `allow_legacy_md5_api=true`):
- `X-NPS-Timestamp`: Unix timestamp in seconds (valid within `±20s`)
- `X-NPS-Nonce` *(required by default unless `hmac_require_nonce=false`, ≤128 chars)*: Single-use replay-protection nonce (`60s` TTL)
- `X-NPS-Body-SHA256` *(optional)*: Lowercase hex SHA-256 of raw request body
- `X-NPS-Signature`: Lowercase hex `HMAC-SHA256(auth_key, payload)` where `payload` joins non-empty fields with `\n`:
  `timestamp \n nonce \n METHOD \n path [\n body_sha256]`

---

## Building from Source

Requires **Go 1.27+**:

```bash
# Build nps and npc binaries
make build

# Run go vet (including GUI package)
make vet && go vet ./gui/...

# Run full test suite with race detector
go test -count=1 -race ./bridge/... ./client/... ./cmd/npc/... ./cmd/nps/... ./lib/... ./server/... ./web/...

# Run Go vulnerability check
go run golang.org/x/vuln/cmd/govulncheck@latest ./bridge/... ./client/... ./cmd/npc/... ./cmd/nps/... ./lib/... ./server/... ./web/...

# Build all multi-platform release archives (pass BUILD_SDK=1 for C shared libraries)
./build.assets.sh
```

Additional documentation is available in [`docs/`](docs/README.md).

---

## License

Licensed under **GNU General Public License v3.0 (GPLv3)** — see [LICENSE](LICENSE) and [lib/mux/LICENSE](lib/mux/LICENSE).
