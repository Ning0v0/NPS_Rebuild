package tool

import (
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	beego "github.com/beego/beego/v2/server/web"
)

func InitPProfFromFile() {
	ip := beego.AppConfig.DefaultString("pprof_ip", "")
	p := beego.AppConfig.DefaultString("pprof_port", "")
	if len(ip) > 0 && len(p) > 0 && common.IsPort(p) {
		common.InitPProfFromArg(ip + ":" + p)
	}
}
