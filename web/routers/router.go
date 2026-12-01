package routers

import (
	"net/http"

	"github.com/Ning0v0/NPS_Rebuild/web/controllers"
	beego "github.com/beego/beego/v2/server/web"
	beecontext "github.com/beego/beego/v2/server/web/context"
)

func setSecurityHeaders(ctx *beecontext.Context) {
	ctx.Output.Header("X-Content-Type-Options", "nosniff")
	ctx.Output.Header("X-Frame-Options", "SAMEORIGIN")
	ctx.Output.Header("Referrer-Policy", "strict-origin-when-cross-origin")
	ctx.Output.Header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	ctx.Output.Header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'self'")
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

	beego.InsertFilter("/*", beego.BeforeStatic, setSecurityHeaders, beego.WithReturnOnOutput(false))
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
