package daemon

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
)

func InitDaemon(f string, runPath string, pidPath string) {
	if len(os.Args) < 2 {
		return
	}
	var args []string
	args = append(args, os.Args[0])
	if len(os.Args) >= 2 {
		args = append(args, os.Args[2:]...)
	}
	args = append(args, "-log=file")
	switch os.Args[1] {
	case "start":
		start(args, f, pidPath, runPath)
		os.Exit(0)
	case "stop":
		stop(f, args[0], pidPath)
		os.Exit(0)
	case "restart":
		stop(f, args[0], pidPath)
		start(args, f, pidPath, runPath)
		os.Exit(0)
	case "status":
		if status(f, pidPath) {
			log.Printf("%s is running", f)
		} else {
			log.Printf("%s is not running", f)
		}
		os.Exit(0)
	case "reload":
		reload(f, pidPath)
		os.Exit(0)
	}
}

func readPidFile(f string, pidPath string) (int, error) {
	b, err := os.ReadFile(filepath.Join(pidPath, f+".pid"))
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, os.ErrInvalid
	}
	return pid, nil
}

func reload(f string, pidPath string) {
	if f == "nps" && !common.IsWindows() && !status(f, pidPath) {
		log.Println("reload fail")
		return
	}
	pid, err := readPidFile(f, pidPath)
	if err != nil {
		log.Fatalln("reload error, invalid or missing pid file:", err)
	}
	if err := signalReload(pid); err == nil {
		log.Println("reload success")
	} else {
		log.Println("reload fail:", err)
	}
}

func status(f string, pidPath string) bool {
	pid, err := readPidFile(f, pidPath)
	if err != nil {
		return false
	}
	return isProcessAlive(pid)
}

func start(osArgs []string, f string, pidPath, runPath string) {
	if status(f, pidPath) {
		log.Printf(" %s is running", f)
		return
	}
	cmd := exec.Command(osArgs[0], osArgs[1:]...)
	if err := cmd.Start(); err != nil {
		log.Println("start error:", err)
		return
	}
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		pid := cmd.Process.Pid
		log.Println("start ok , pid:", pid, "config path:", runPath)
		if err := os.WriteFile(filepath.Join(pidPath, f+".pid"), []byte(strconv.Itoa(pid)), 0600); err != nil {
			log.Println("write pid file error:", err)
		}
		_ = cmd.Process.Release()
	} else {
		log.Println("start error")
	}
}

func stop(f string, p string, pidPath string) {
	if !status(f, pidPath) {
		log.Printf(" %s is not running", f)
		return
	}
	pid, err := readPidFile(f, pidPath)
	if err != nil {
		log.Fatalln("stop error, invalid or missing pid file:", err)
	}
	if err := signalStop(pid, p); err != nil {
		log.Println("stop error,", err)
	} else {
		_ = os.Remove(filepath.Join(pidPath, f+".pid"))
		log.Println("stop ok")
	}
}
