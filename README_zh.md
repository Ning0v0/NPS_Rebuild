# NPS Rebuild

[![CI](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/ci.yml/badge.svg)](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/ci.yml)
[![Release](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/release.yml/badge.svg)](https://github.com/Ning0v0/NPS_Rebuild/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/Ning0v0/NPS_Rebuild)](https://github.com/Ning0v0/NPS_Rebuild/releases)
[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go)](https://go.dev/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[English](README.md) | [繁體/簡體中文](README_zh.md)

**NPS Rebuild** 是基於已停止維護的 [`ehang-io/nps`](https://github.com/ehang-io/nps) 持續維護、現代化與全面安全加固的分支版本。在**完全向下相容既有 `npc 0.26.x` 客戶端**（`Core version: 0.26.0`）的同時，重構並修復了核心多路複用引擎、Web 框架、代理層、安全性與可觀測性。

![NPS Web 管理介面](image/web.png)

---

## 相較原版 v0.26.10 的核心改進（`v0.27.x`）

- **現代化 Go 工具鏈與依賴**：升級至 Go `1.27+`、[`beego/v2`](https://github.com/beego/beego)（`v2.3.10`）、[`xtaci/kcp-go/v5`](https://github.com/xtaci/kcp-go) 與 [`fyne.io/fyne/v2`](https://fyne.io/fyne)（`v2.8.3`），並通過 `govulncheck` **0 已知漏洞**掃描。
- **內化並修復多路複用引擎（`lib/mux`）**：移除廢棄的 `ehang.io/nps-mux` 依賴，修復檔案描述符（FD）洩漏、無鎖佇列／視窗 Data Race、零長度封包 DoS、寫入超時阻塞與頻寬計算除零溢位。
- **重寫 HTTP/HTTPS 反向代理**：改用 Go 標準庫 `net/http/httputil.ReverseProxy`，支援 SSE／WebSocket 串流、CRLF Header 過濾、精確網域優先於泛解析的確定性路由，以及依 Cookie／Method／實際網域隔離的 TTL 快取。
- **全方位安全加固**：
  - Web 密碼採用 Bcrypt 雜湊儲存、登入輪換 Session ID、全面 CSRF 防護（含登出保護）、CSP 與安全標頭，並將前端升級至 jQuery `3.7.1`、Bootstrap `4.6.2`、Popper `1.16.1` 與 `bootstrap-table` `1.22.6`（`escape: true` + 全面跳脫）。
  - 強化多用戶 RBAC 權限隔離、隧道模式／允許埠／泛解析白名單檢查，阻斷空密碼 `secret`/`p2p` 跨租戶越權、設定模式客戶端覆寫與遠端 Panic DoS。
  - 登入、註冊、`/auth/getauthkey`、Bridge 金鑰驗證與 `WORK_SECRET` 猜測全面加上來源 IP 節流保護，並支援 `trusted_proxies` 反代真實 IP 解析。
  - 新增嚴格 CA 憑證驗證選項（服務端 `bridge_tls_cert_file` / `bridge_tls_key_file`、客戶端 `-tls_ca` / `-tls_server_name`），防禦 `crypt=true` 隧道遭中間人攻擊。
  - API 認證支援現代 `HMAC-SHA256`（`X-NPS-Signature`、`X-NPS-Timestamp`、`X-NPS-Nonce`、`X-NPS-Body-SHA256`），同時維持舊版 MD5 `auth_key` 相容。
  - `nps update` / `npc update` 自更新改用純標準庫防 Tar-Slip／符號連結解壓並強制驗證 SHA-256 `checksums.txt`。
- **穩定性與維運監控**：
  - 支援 `SIGTERM` / `SIGINT` 優雅停機並自動刷新資料持久化、`SIGUSR1` 熱重載 `allow_ports`、`/healthz` 健康檢查、Prometheus `/metrics` 指標，以及標準 JSON 陣列資料庫格式（自動相容遷移舊版 `\n*#*` 格式）。

---

## 支援功能與代理模式

- **完整協定支援**：`tcp`、`udp`、`http`/`https` 域名反代（支援 SNI 透傳或 TLS 終結與多憑證）、`httpProxy`、`socks5`（TCP + UDP ASSOCIATE）、`secret` 私密代理、`p2p` 穿透與 `file` 本地檔案代理。
- **連接埠複用（`lib/pmux`）**：單一埠口同時承載客戶端 Bridge、HTTP、HTTPS 與 Web 管理介面。
- **精細控管**：客戶端速率限制、總流量限制、最大連線數、最大隧道數、Basic 認證、自訂 Header／Host 改寫與健康檢查故障切換。
- **跨平台支援**：提供 Linux（`amd64`、`386`、`arm64`、`arm`、`arm_v5/v6/v7`、`mips`、`mipsle`、`mips64`、`mips64le`）、Windows（`amd64`、`386`、`arm64`）、macOS（`amd64`、`arm64`）、FreeBSD（`amd64`、`386`、`arm`、`arm64`）、C SDK（`npc_sdk.tar.gz`）及多架構 Docker 映像。

---

## 快速開始

### 1. 下載發行版

前往 [GitHub Releases](https://github.com/Ning0v0/NPS_Rebuild/releases) 下載對應作業系統與架構的 Server（`nps`）與 Client（`npc`）壓縮包，建議搭配 `checksums.txt` 校驗 SHA-256：

```bash
sha256sum -c checksums.txt --ignore-missing
```

### 2. 啟動服務端（`nps`）

```bash
tar -xzf linux_amd64_server.tar.gz

# 安裝為系統服務（Linux/macOS 配置位於 /etc/nps，Windows 位於 C:\Program Files\nps）
sudo ./nps install
sudo nps start

# 或直接於前景啟動
./nps
```

預設連接埠（`conf/nps.conf`）：
- `80` / `443`：HTTP / HTTPS 域名代理
- `8024`：客戶端網橋通訊埠
- `8080`：Web 管理介面（`https://<伺服器IP>:8080`，強制 HTTPS 加密存取；明文 HTTP `GET` 將 `307` 重新導向至 HTTPS，明文登入／API 請求一律回傳 `426` 拒絕；僅本機回環 `/healthz` 探針維持放行）

> **正式環境安全檢查清單（`conf/nps.conf`）**：
> 1. 務必修改預設的 `web_username=admin` 與 `web_password=123`（可直接在管理員後台側邊欄「修改密碼」更新，或將 bcrypt 雜湊寫入 `conf/nps.conf`）。
> 2. 預設已停用 `public_vkey`（註解關閉）；若啟用 Web API，請替換預設 16 位元組 `auth_crypt_key` 並設定高強度 `auth_key`（預設停用舊版 MD5 API `allow_legacy_md5_api=false` 且強制 HMAC `X-NPS-Nonce` 防重放）。
> 3. 首次啟動時 `nps` 會自動於 `web_cert_file` / `web_key_file`（預設 `conf/web.pem`、`conf/web.key`）產生每台主機獨立的自簽 ECDSA 憑證；建議於正式環境更換為可信憑證（或置於 Nginx／Cloudflare 等 HTTPS 反向代理後方時設定 `web_open_ssl=false` 與 `trusted_proxies`），並設定 `web_host` / `web_allowed_hosts` 鎖定跳轉白名單。
> 4. 在不可信網路上使用 `crypt=true` 加密隧道時，建議配置 `bridge_tls_cert_file`/`bridge_tls_key_file` 並於客戶端加上 `-tls_ca` 與 `-tls_server_name`（亦支援於 `npc.conf` 的 `[common]` 設定）。*（註：為維持對 `npc 0.26.x` 向下相容，網橋控制握手、SOCKS5 UDP `udp5`、`file` 模式、`p2p` 傳輸與 `secret` 訪客端到伺服器端維持 `0.26.x` 未加密協定行為。）*

### 3. 連線客戶端（`npc`）

```bash
# 命令列金鑰模式（可於 Web 面板客戶端展開列複製）
./npc -server=<伺服器IP>:8024 -vkey=<客戶端密鑰> -type=tcp

# 啟用嚴格服務端 TLS 憑證驗證
./npc -server=<伺服器IP>:8024 -vkey=<客戶端密鑰> -type=tcp -tls_ca=/path/to/ca.pem -tls_server_name=nps.example.com

# 或使用設定檔模式
./npc -config=conf/npc.conf
```

### 4. Docker / GHCR 部署

```bash
# 服務端（掛載自訂 conf 目錄至 /conf）
docker run -d --name nps --restart unless-stopped --net=host \
  -v $(pwd)/conf:/conf \
  ghcr.io/ning0v0/nps-rebuild:latest

# 客戶端（以非 root UID 65532 運行）
docker run -d --name npc --restart unless-stopped \
  ghcr.io/ning0v0/npc-rebuild:latest \
  -server=<伺服器IP>:8024 -vkey=<客戶端密鑰> -type=tcp
```

---

## 監控與開發構建

- **健康與指標端點**：`/healthz` 對未鑑權探針回傳精簡 `{"status":"ok"}`（放行本機回環 HTTP 探針），通過管理員／API 認證才顯示版本與數量統計；`/metrics` 提供 Prometheus 格式指標（需設定 `metrics_enabled=true` 或通過管理員／API 認證）。
- **原始碼編譯與測試（需 Go 1.27+）**：

```bash
make build
make vet && go vet ./gui/...
go test -count=1 -race ./bridge/... ./client/... ./cmd/npc/... ./cmd/nps/... ./lib/... ./server/... ./web/...
go run golang.org/x/vuln/cmd/govulncheck@latest ./bridge/... ./client/... ./cmd/npc/... ./cmd/nps/... ./lib/... ./server/... ./web/...
```

更多說明請參考 [`docs/`](docs/README.md)。

---

## 授權條款

本專案採用 **GNU General Public License v3.0 (GPLv3)** 授權，詳見 [LICENSE](LICENSE) 與 [lib/mux/LICENSE](lib/mux/LICENSE)。
