package client

import (
	"container/heap"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/sheap"
	"github.com/beego/beego/v2/core/logs"
)

var (
	healthMu      sync.Mutex
	healthWriteMu sync.Mutex
	isStart       bool
	serverConn    *conn.Conn
	healthStopCh  chan struct{}
)

func getHealthConn() *conn.Conn {
	healthMu.Lock()
	defer healthMu.Unlock()
	return serverConn
}

func heathCheck(healths []*file.Health, c *conn.Conn) bool {
	healthMu.Lock()
	if healthStopCh != nil {
		close(healthStopCh)
		healthStopCh = nil
	}
	serverConn = c

	h := &sheap.IntHeap{}
	now := time.Now()
	for _, v := range healths {
		if v.HealthMaxFail > 0 && v.HealthCheckTimeout > 0 && v.HealthCheckInterval > 0 {
			v.Lock()
			v.HealthNextTime = now.Add(time.Duration(v.HealthCheckInterval) * time.Second)
			v.HealthMap = make(map[string]int)
			nextNs := v.HealthNextTime.UnixNano()
			v.Unlock()
			heap.Push(h, nextNs)
		}
	}
	if h.Len() == 0 {
		isStart = false
		healthMu.Unlock()
		return true
	}
	stopCh := make(chan struct{})
	healthStopCh = stopCh
	isStart = true
	healthMu.Unlock()

	go session(healths, h, stopCh)
	return true
}

func session(healths []*file.Health, h *sheap.IntHeap, stopCh <-chan struct{}) {
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		if h.Len() == 0 {
			logs.Error("health check error: no active targets")
			healthMu.Lock()
			if healthStopCh == stopCh {
				isStart = false
				healthStopCh = nil
			}
			healthMu.Unlock()
			return
		}
		nextNs := heap.Pop(h).(int64)
		if wait := time.Until(time.Unix(0, nextNs)); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		now := time.Now()
		for _, v := range healths {
			if v.HealthMaxFail <= 0 || v.HealthCheckTimeout <= 0 || v.HealthCheckInterval <= 0 {
				continue
			}
			v.Lock()
			due := !v.HealthNextTime.After(now) || v.HealthNextTime.UnixNano() <= nextNs
			if due {
				v.HealthNextTime = now.Add(time.Duration(v.HealthCheckInterval) * time.Second)
				nextItemNs := v.HealthNextTime.UnixNano()
				v.Unlock()
				go check(v)
				heap.Push(h, nextItemNs)
			} else {
				v.Unlock()
			}
		}
	}
}

// check probes all comma-separated targets and reports state transitions to the server.
func check(t *file.Health) {
	arr := strings.Split(t.HealthCheckTarget, ",")
	for _, rawTarget := range arr {
		v := strings.TrimSpace(rawTarget)
		if v == "" {
			continue
		}
		var err error
		if t.HealthCheckType == "tcp" {
			var c net.Conn
			c, err = net.DialTimeout("tcp", v, time.Duration(t.HealthCheckTimeout)*time.Second)
			if err == nil {
				_ = c.Close()
			}
		} else {
			httpCli := &http.Client{Timeout: time.Duration(t.HealthCheckTimeout) * time.Second}
			rs, reqErr := httpCli.Get("http://" + v + t.HttpHealthUrl)
			err = reqErr
			if rs != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(rs.Body, 4096))
				_ = rs.Body.Close()
				if err == nil && rs.StatusCode != http.StatusOK {
					err = errors.New("status code is not match")
				}
			}
		}

		sc := getHealthConn()
		t.Lock()
		if t.HealthMap == nil {
			t.HealthMap = make(map[string]int)
		}
		if err != nil {
			t.HealthMap[v]++
			if t.HealthMap[v] == t.HealthMaxFail && sc != nil {
				healthWriteMu.Lock()
				_, _ = sc.SendHealthInfo(v, "0")
				healthWriteMu.Unlock()
			}
		} else if t.HealthMap[v] >= t.HealthMaxFail {
			if sc != nil {
				healthWriteMu.Lock()
				_, _ = sc.SendHealthInfo(v, "1")
				healthWriteMu.Unlock()
			}
			t.HealthMap[v] = 0
		} else {
			t.HealthMap[v] = 0
		}
		t.Unlock()
	}
}
