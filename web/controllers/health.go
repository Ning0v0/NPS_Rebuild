package controllers

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/Ning0v0/NPS_Rebuild/server"
	beego "github.com/beego/beego/v2/server/web"
)

type HealthController struct {
	beego.Controller
}

func (h *HealthController) isAuthedAdminOrAPI() (authed bool, rateLimited bool) {
	isAdminSess, _ := h.GetSession("isAdmin").(bool)
	if h.GetSession("auth") == true && isAdminSess {
		epoch, ok := h.GetSession("adminEpoch").(uint64)
		if ok && epoch == currentAdminSessionEpoch() {
			return true, false
		}
	}
	nowTime := time.Now()
	nowUnix := nowTime.Unix()
	md5Key := h.GetString("auth_key")
	ts, _ := h.GetInt("timestamp", 0)
	cfgKey := beego.AppConfig.DefaultString("auth_key", "")
	hmacSig := h.Ctx.Input.Header("X-NPS-Signature")
	hmacTs := h.Ctx.Input.Header("X-NPS-Timestamp")
	hmacNonce := h.Ctx.Input.Header("X-NPS-Nonce")
	hmacBodyHash := h.Ctx.Input.Header("X-NPS-Body-SHA256")
	hasAPICreds := md5Key != "" || hmacSig != "" || hmacTs != ""
	clientIP := resolveClientIP(h.Ctx.Request)
	if hasAPICreds && apiAuthLimiter.IsBlocked(clientIP, nowTime) {
		return false, true
	}
	if isValidHMACAPIAuth(
		hmacSig,
		hmacTs,
		hmacNonce,
		hmacBodyHash,
		h.Ctx.Input.RequestBody,
		h.Ctx.Request.Method,
		h.Ctx.Request.URL.Path,
		h.Ctx.Request.URL.RawQuery,
		cfgKey,
		nowUnix,
	) || isValidAPIAuth(md5Key, ts, cfgKey, nowUnix) {
		apiAuthLimiter.Clear(clientIP)
		return true, false
	}
	if hasAPICreds {
		apiAuthLimiter.RecordFailure(clientIP, nowTime)
	}
	return false, false
}

func collectMetricsSnapshot() (clientsTotal, clientsOnline, tunnelsTotal, tunnelsRunning, hostsTotal int, inletBytes, exportBytes, activeConns int64) {
	db := file.GetDb()
	if db == nil || db.JsonDb == nil {
		return
	}
	db.JsonDb.Clients.Range(func(_, v interface{}) bool {
		c := v.(*file.Client)
		c.RLock()
		noDisplay := c.NoDisplay
		connected := c.IsConnect
		cid := c.Id
		cFlow := c.Flow
		c.RUnlock()
		if noDisplay {
			return true
		}
		clientsTotal++
		if server.Bridge != nil {
			if _, ok := server.Bridge.Client.Load(cid); ok {
				clientsOnline++
			}
		} else if connected {
			clientsOnline++
		}
		activeConns += int64(atomic.LoadInt32(&c.NowConn))
		if cFlow != nil {
			in, out := cFlow.Snapshot()
			inletBytes += in
			exportBytes += out
		}
		return true
	})
	tunnelsTotal = common.GeSynctMapLen(&db.JsonDb.Tasks)
	db.JsonDb.Tasks.Range(func(k, _ interface{}) bool {
		if _, ok := server.RunList.Load(k); ok {
			tunnelsRunning++
		}
		return true
	})
	hostsTotal = common.GeSynctMapLen(&db.JsonDb.Hosts)
	return
}

// Healthz returns minimal {"status":"ok"} to unauthenticated probes (such as Docker/Kubernetes
// loopback healthchecks) and full server telemetry only when authenticated.
func (h *HealthController) Healthz() {
	if !IsRequestHTTPS(h.Ctx.Request) && !IsLoopbackHealthProbe(h.Ctx.Request) {
		rejectInsecureHTTP(&h.Controller)
		return
	}
	authed, _ := h.isAuthedAdminOrAPI()
	if !authed {
		h.Data["json"] = map[string]interface{}{
			"status": "ok",
		}
		_ = h.ServeJSON()
		return
	}
	clientsTotal, clientsOnline, tunnelsTotal, tunnelsRunning, hostsTotal, _, _, _ := collectMetricsSnapshot()
	h.Data["json"] = map[string]interface{}{
		"status":          "ok",
		"version":         version.VERSION,
		"clients_total":   clientsTotal,
		"clients_online":  clientsOnline,
		"tunnels_total":   tunnelsTotal,
		"tunnels_running": tunnelsRunning,
		"hosts_total":     hostsTotal,
	}
	_ = h.ServeJSON()
}

// Metrics serves Prometheus-format metrics when metrics_enabled=true or when authenticated via admin session / API key.
func (h *HealthController) Metrics() {
	if !IsRequestHTTPS(h.Ctx.Request) {
		rejectInsecureHTTP(&h.Controller)
		return
	}
	metricsEnabled, _ := beego.AppConfig.Bool("metrics_enabled")
	if !metricsEnabled {
		authed, rateLimited := h.isAuthedAdminOrAPI()
		if rateLimited {
			h.Ctx.Output.SetStatus(http.StatusTooManyRequests)
			_ = h.Ctx.Output.Body([]byte("too many invalid API auth attempts\n"))
			return
		}
		if !authed {
			h.Ctx.Output.SetStatus(http.StatusForbidden)
			_ = h.Ctx.Output.Body([]byte("metrics disabled; enable metrics_enabled=true or authenticate as admin\n"))
			return
		}
	}

	clientsTotal, clientsOnline, tunnelsTotal, tunnelsRunning, hostsTotal, inletBytes, exportBytes, activeConns := collectMetricsSnapshot()
	var b strings.Builder
	b.WriteString("# HELP nps_clients_total Total configured NPS clients.\n")
	b.WriteString("# TYPE nps_clients_total gauge\n")
	fmt.Fprintf(&b, "nps_clients_total %d\n", clientsTotal)
	b.WriteString("# HELP nps_clients_online Currently connected NPS clients.\n")
	b.WriteString("# TYPE nps_clients_online gauge\n")
	fmt.Fprintf(&b, "nps_clients_online %d\n", clientsOnline)
	b.WriteString("# HELP nps_tunnels_total Total configured tunnels.\n")
	b.WriteString("# TYPE nps_tunnels_total gauge\n")
	fmt.Fprintf(&b, "nps_tunnels_total %d\n", tunnelsTotal)
	b.WriteString("# HELP nps_tunnels_running Currently running tunnels.\n")
	b.WriteString("# TYPE nps_tunnels_running gauge\n")
	fmt.Fprintf(&b, "nps_tunnels_running %d\n", tunnelsRunning)
	b.WriteString("# HELP nps_hosts_total Total configured HTTP/HTTPS hosts.\n")
	b.WriteString("# TYPE nps_hosts_total gauge\n")
	fmt.Fprintf(&b, "nps_hosts_total %d\n", hostsTotal)
	b.WriteString("# HELP nps_active_connections Current active proxied connections.\n")
	b.WriteString("# TYPE nps_active_connections gauge\n")
	fmt.Fprintf(&b, "nps_active_connections %d\n", activeConns)
	b.WriteString("# HELP nps_flow_inlet_bytes_total Total incoming proxy traffic in bytes.\n")
	b.WriteString("# TYPE nps_flow_inlet_bytes_total counter\n")
	fmt.Fprintf(&b, "nps_flow_inlet_bytes_total %d\n", inletBytes)
	b.WriteString("# HELP nps_flow_export_bytes_total Total outgoing proxy traffic in bytes.\n")
	b.WriteString("# TYPE nps_flow_export_bytes_total counter\n")
	fmt.Fprintf(&b, "nps_flow_export_bytes_total %d\n", exportBytes)

	h.Ctx.Output.Header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_ = h.Ctx.Output.Body([]byte(b.String()))
}
