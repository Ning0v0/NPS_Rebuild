package common

import (
	"sync"

	"github.com/beego/beego/v2/core/logs"
)

const MaxMsgLen = 5000

var (
	logMsgsMu sync.Mutex
	logMsgs   string
)

func init() {
	logs.Register("store", func() logs.Logger {
		return new(StoreMsg)
	})
}

func GetLogMsg() string {
	logMsgsMu.Lock()
	defer logMsgsMu.Unlock()
	return logMsgs
}

type StoreMsg struct{}

func (lg *StoreMsg) Init(config string) error {
	return nil
}

func (lg *StoreMsg) WriteMsg(lm *logs.LogMsg) error {
	if lm == nil {
		return nil
	}
	m := lm.When.Format("2006-01-02 15:04:05") + " " + lm.Msg + "\r\n"
	logMsgsMu.Lock()
	defer logMsgsMu.Unlock()
	logMsgs += m
	if len(logMsgs) > MaxMsgLen {
		logMsgs = logMsgs[len(logMsgs)-MaxMsgLen:]
	}
	return nil
}

func (lg *StoreMsg) Destroy() {}

func (lg *StoreMsg) Flush() {}

func (lg *StoreMsg) SetFormatter(_ logs.LogFormatter) {}
