package appinit

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"sync"
)

var (
	mu         sync.Mutex
	origStderr *os.File
	pipeWriter *os.File
	doneCh     chan struct{}
)

func init() {
	r, w, err := os.Pipe()
	if err != nil {
		return
	}
	orig := os.Stderr
	done := make(chan struct{})
	origStderr = orig
	pipeWriter = w
	doneCh = done
	os.Stderr = w

	go func() {
		defer close(done)
		reader := bufio.NewReader(r)
		for {
			line, readErr := reader.ReadBytes('\n')
			if len(line) > 0 {
				if !bytes.Contains(line, []byte("init global config instance failed.")) {
					_, _ = orig.Write(line)
				}
			}
			if readErr != nil {
				if readErr != io.EOF {
					_, _ = orig.WriteString(readErr.Error() + "\n")
				}
				break
			}
		}
		_ = r.Close()
	}()
}

// RestoreStderr flushes any buffered init stderr output and restores os.Stderr.
func RestoreStderr() {
	mu.Lock()
	w := pipeWriter
	orig := origStderr
	done := doneCh
	pipeWriter = nil
	origStderr = nil
	doneCh = nil
	mu.Unlock()

	if orig != nil {
		os.Stderr = orig
	}
	if w != nil {
		_ = w.Close()
	}
	if done != nil {
		<-done
	}
}
