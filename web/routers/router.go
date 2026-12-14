package routers

import (
	"net/http"
	"strings"

	"github.com/Ning0v0/NPS_Rebuild/web/controllers"
	beego "github.com/beego/beego/v2/server/web"
	beecontext "github.com/beego/beego/v2/server/web/context"
)

func enforceHTTPSAndSecurityHeaders(ctx *beecontext.Context) {
	if !controllers.IsRequestHTTPS(ctx.Request) {
		if controllers.IsLoopbackHealthProbe(ctx.Request) {
			ctx.Output.Header("X-Content-Type-Options", "nosniff")
			return
		}
		openSSLSetting := strings.ToLower(strings.TrimSpace(beego.AppConfig.DefaultString("web_open_ssl", "")))
		trustedProxies := strings.TrimSpace(beego.AppConfig.DefaultString("trusted_proxies", ""))
		reverseProxyMode := openSSLSetting == "false" && trustedProxies != ""

		method := ctx.Request.Method
		isReadMethod := method == http.MethodGet || method == http.MethodHead
		isXHR := strings.EqualFold(ctx.Input.Header("X-Requested-With"), "XMLHttpRequest")
		if !reverseProxyMode && isReadMethod && !isXHR && controllers.IsAllowedRedirectHost(ctx.Request.Host) {
			target := "https://" + ctx.Request.Host + ctx.Request.URL.RequestURI()
			ctx.Redirect(http.StatusTemporaryRedirect, target)
			return
		}
		ctx.Output.SetStatus(http.StatusUpgradeRequired)
		ctx.Output.Header("Cache-Control", "no-store")
		if isXHR || !isReadMethod {
			ctx.Output.Header("Content-Type", "application/json; charset=utf-8")
			_ = ctx.Output.Body([]byte(`{"status":0,"msg":"HTTPS is required"}`))
		} else {
			ctx.Output.Header("Content-Type", "text/plain; charset=utf-8")
			_ = ctx.Output.Body([]byte("HTTPS is required"))
		}
		return
	}

	ctx.Output.Header("Strict-Transport-Security", "max-age=31536000")
	ctx.Output.Header("X-Content-Type-Options", "nosniff")
	ctx.Output.Header("X-Frame-Options", "SAMEORIGIN")
	ctx.Output.Header("Referrer-Policy", "strict-origin-when-cross-origin")
	ctx.Output.Header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	// Note: 'unsafe-inline' remains on script-src/style-src because legacy Beego HTML templates
	// use inline <script> blocks, inline event handlers (onclick/onsubmit), and Bootstrap Table
	// column formatters; all user-controlled fields are strictly HTML-escaped and CSRF-protected.
	ctx.Output.Header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'")
}

func Init() {
	// Configure Beego v2 session & body flags BEFORE registering routes so
	// ControllerInfo.sessionOn captures SessionOn=true at registration time.
	beego.BConfig.CopyRequestBody = true
	beego.BConfig.WebConfig.Session.SessionOn = true
	beego.BConfig.WebConfig.Session.SessionName = "nps_session"
	beego.BConfig.WebConfig.Session.SessionDisableHTTPOnly = false
	beego.BConfig.WebConfig.Session.SessionEnableSidInURLQuery = false
	beego.BConfig.WebConfig.Session.SessionEnableSidInHTTPHeader = false
	beego.BConfig.WebConfig.Session.SessionCookieSameSite = http.SameSiteLaxMode

	beego.InsertFilter("/*", beego.BeforeStatic, enforceHTTPSAndSecurityHeaders, beego.WithReturnOnOutput(true))
	web_base_url := beego.AppConfig.DefaultString("web_base_url", "")
	if len(web_base_url) > 0 {
		ns := beego.NewNamespace(web_base_url,
			beego.NSRouter("/", &controllers.IndexController{}, "*:Index"),
			beego.NSRouter("/healthz", &controllers.HealthController{}, "get:Healthz"),
			beego.NSRouter("/metrics", &controllers.HealthController{}, "get:Metrics"),
			beego.NSAutoRouter(&controllers.IndexController{}),
			beego.NSAutoRouter(&controllers.LoginController{}),
			beego.NSAutoRouter(&controllers.ClientController{}),
			beego.NSAutoRouter(&controllers.AuthController{}),
		)
		beego.AddNamespace(ns)
	} else {
		beego.Router("/", &controllers.IndexController{}, "*:Index")
		beego.Router("/healthz", &controllers.HealthController{}, "get:Healthz")
		beego.Router("/metrics", &controllers.HealthController{}, "get:Metrics")
		beego.AutoRouter(&controllers.IndexController{})
		beego.AutoRouter(&controllers.LoginController{})
		beego.AutoRouter(&controllers.ClientController{})
		beego.AutoRouter(&controllers.AuthController{})
	}
}
