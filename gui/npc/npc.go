package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
	"github.com/Ning0v0/NPS_Rebuild/client"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/daemon"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/beego/beego/v2/core/logs"
)

func main() {
	daemon.InitDaemon("npc", common.GetRunPath(), common.GetTmpPath())
	_ = logs.SetLogger("store")
	application := app.New()
	window := application.NewWindow("Npc " + version.VERSION)
	window.SetContent(WidgetScreen())
	window.Resize(fyne.NewSize(910, 350))
	window.ShowAndRun()
}

var (
	uiMu      sync.Mutex
	start     bool
	closing   bool
	status    = "Start!"
	connType  = "tcp"
	cl        *client.TRPClient
	stopCh    chan struct{}
	refreshCh = make(chan string, 8)
)

func WidgetScreen() fyne.CanvasObject {
	return container.NewBorder(nil, nil, nil, nil, makeMainTab())
}

func makeMainTab() *fyne.Container {
	serverPort := widget.NewEntry()
	serverPort.SetPlaceHolder("Server:Port")

	vKey := widget.NewEntry()
	vKey.SetPlaceHolder("Vkey")
	radio := widget.NewRadioGroup([]string{"tcp", "kcp"}, func(s string) {
		uiMu.Lock()
		connType = s
		uiMu.Unlock()
	})
	radio.Horizontal = true

	button := widget.NewButton(status, func() {
		uiMu.Lock()
		ct := connType
		uiMu.Unlock()
		onclick(serverPort.Text, vKey.Text, ct)
	})
	go func() {
		for label := range refreshCh {
			text := label
			fyne.Do(func() {
				button.SetText(text)
			})
		}
	}()

	lo := widget.NewMultiLineEntry()
	lo.Disable()
	lo.Resize(fyne.NewSize(910, 250))
	slo := container.NewScroll(lo)
	slo.Resize(fyne.NewSize(910, 250))
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var lastMsg string
		for range ticker.C {
			msg := common.GetLogMsg()
			if msg == lastMsg {
				continue
			}
			lastMsg = msg
			fyne.Do(func() {
				lo.SetText(msg)
				slo.Resize(fyne.NewSize(910, 250))
			})
		}
	}()

	sp, vk, ct := loadConfig()
	if sp != "" && vk != "" && ct != "" {
		serverPort.SetText(sp)
		vKey.SetText(vk)
		uiMu.Lock()
		connType = ct
		uiMu.Unlock()
		radio.SetSelected(ct)
		onclick(sp, vk, ct)
	}

	return container.NewVBox(
		widget.NewLabel("Npc "+version.VERSION),
		serverPort,
		vKey,
		radio,
		button,
		slo,
	)
}

func sendStatus(label string) {
	select {
	case refreshCh <- label:
	default:
	}
}

func onclick(s, v, c string) {
	s = strings.TrimSpace(s)
	v = strings.TrimSpace(v)
	c = strings.TrimSpace(c)
	uiMu.Lock()
	start = !start
	if start {
		closing = false
		status = "Stop!"
		if stopCh != nil {
			close(stopCh)
		}
		myStop := make(chan struct{})
		stopCh = myStop
		uiMu.Unlock()

		fmt.Println("submit", s, v, c)
		sp, vk, ct := loadConfig()
		if sp != s || vk != v || ct != c {
			saveConfig(s, v, c)
		}
		sendStatus("Stop!")

		go func() {
			for {
				newCli := client.NewRPClient(s, v, c, "", nil, 60)
				uiMu.Lock()
				cl = newCli
				uiMu.Unlock()
				sendStatus("Stop!")
				newCli.Start()
				logs.Warn("client closed, reconnecting in 5 seconds...")

				uiMu.Lock()
				isClosing := closing
				uiMu.Unlock()
				if isClosing {
					return
				}
				sendStatus("Reconnecting...")
				select {
				case <-myStop:
					return
				case <-time.After(5 * time.Second):
				}
			}
		}()
	} else {
		status = "Start!"
		closing = true
		if stopCh != nil {
			close(stopCh)
			stopCh = nil
		}
		oldCli := cl
		cl = nil
		uiMu.Unlock()

		if oldCli != nil {
			go oldCli.Close()
		}
		sendStatus("Start!")
	}
}

func getDir() (dir string, err error) {
	if runtime.GOOS != "android" {
		dir, err = os.UserConfigDir()
		if err != nil {
			return
		}
		dir = filepath.Join(dir, "nps")
		_ = os.MkdirAll(dir, 0700)
	} else {
		dir = "/data/data/org.nps.client/files"
	}
	return
}

func saveConfig(host, vkey, connType string) {
	data := strings.Join([]string{host, vkey, connType}, "\n")
	ph, err := getDir()
	if err != nil {
		logs.Warn("not found config dir")
		return
	}
	cfgPath := filepath.Join(ph, "npc.conf")
	if err := os.WriteFile(cfgPath, []byte(data), 0600); err != nil {
		logs.Error(err)
	}
}

func loadConfig() (host, vkey, connType string) {
	ph, err := getDir()
	if err != nil {
		logs.Warn("not found config dir")
		return
	}
	f, err := os.Open(filepath.Join(ph, "npc.conf"))
	if err != nil {
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		logs.Error(err)
		return
	}
	li := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(li) < 3 {
		return "", "", ""
	}
	return strings.TrimSpace(li[0]), strings.TrimSpace(li[1]), strings.TrimSpace(li[2])
}
