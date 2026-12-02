package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
)

// Keep it in sync with the template from service_sysv_linux.go file
// Use "ps | grep -v grep | grep $(get_pid)" because "ps PID" may not work on OpenWrt
const SysvScript = `#!/bin/sh
# For RedHat and cousins:
# chkconfig: - 99 01
# description: {{.Description}}
# processname: {{.Path}}
### BEGIN INIT INFO
# Provides:          {{.Path}}
# Required-Start:
# Required-Stop:
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: {{.DisplayName}}
# Description:       {{.Description}}
### END INIT INFO
cmd="{{.Path}}{{range .Arguments}} {{.|cmd}}{{end}}"
name=$(basename $(readlink -f $0))
pid_file="/var/run/$name.pid"
stdout_log="/var/log/$name.log"
stderr_log="/var/log/$name.err"
[ -e /etc/sysconfig/$name ] && . /etc/sysconfig/$name
get_pid() {
    cat "$pid_file"
}
is_running() {
    [ -f "$pid_file" ] && ps | grep -v grep | grep $(get_pid) > /dev/null 2>&1
}
case "$1" in
    start)
        if is_running; then
            echo "Already started"
        else
            echo "Starting $name"
            {{if .WorkingDirectory}}cd '{{.WorkingDirectory}}'{{end}}
            $cmd >> "$stdout_log" 2>> "$stderr_log" &
            echo $! > "$pid_file"
            if ! is_running; then
                echo "Unable to start, see $stdout_log and $stderr_log"
                exit 1
            fi
        fi
    ;;
    stop)
        if is_running; then
            echo -n "Stopping $name.."
            kill $(get_pid)
            for i in $(seq 1 10)
            do
                if ! is_running; then
                    break
                fi
                echo -n "."
                sleep 1
            done
            echo
            if is_running; then
                echo "Not stopped; may still be shutting down or shutdown may have failed"
                exit 1
            else
                echo "Stopped"
                if [ -f "$pid_file" ]; then
                    rm "$pid_file"
                fi
            fi
        else
            echo "Not running"
        fi
    ;;
    restart)
        $0 stop
        if is_running; then
            echo "Unable to stop, will not attempt to start"
            exit 1
        fi
        $0 start
    ;;
    status)
        if is_running; then
            echo "Running"
        else
            echo "Stopped"
            exit 1
        fi
    ;;
    *)
    echo "Usage: $0 {start|stop|restart|status}"
    exit 1
    ;;
esac
exit 0
`

const SystemdScript = `[Unit]
Description={{.Description}}
ConditionFileIsExecutable={{.Path|cmdEscape}}
{{range $i, $dep := .Dependencies}} 
{{$dep}} {{end}}
[Service]
LimitNOFILE=65536
StartLimitInterval=5
StartLimitBurst=10
ExecStart={{.Path|cmdEscape}}{{range .Arguments}} {{.|cmd}}{{end}}
{{if .ChRoot}}RootDirectory={{.ChRoot|cmd}}{{end}}
{{if .WorkingDirectory}}WorkingDirectory={{.WorkingDirectory|cmdEscape}}{{end}}
{{if .UserName}}User={{.UserName}}{{end}}
{{if .ReloadSignal}}ExecReload=/bin/kill -{{.ReloadSignal}} "$MAINPID"{{end}}
{{if .PIDFile}}PIDFile={{.PIDFile|cmd}}{{end}}
{{if and .LogOutput .HasOutputFileSupport -}}
StandardOutput=file:/var/log/{{.Name}}.out
StandardError=file:/var/log/{{.Name}}.err
{{- end}}
Restart=always
RestartSec=120
[Install]
WantedBy=multi-user.target
`

func UpdateNps() {
	destPath := downloadLatest("server")
	defer os.RemoveAll(destPath)
	copyStaticFile(destPath, "nps")
	fmt.Println("Update completed, please restart")
}

func UpdateNpc() {
	destPath := downloadLatest("client")
	defer os.RemoveAll(destPath)
	copyStaticFile(destPath, "npc")
	fmt.Println("Update completed, please restart")
}

type release struct {
	TagName string `json:"tag_name"`
}

const (
	maxReleaseAPIBytes     = 1 << 20   // 1 MB
	maxReleaseArchiveBytes = 128 << 20 // 128 MB
	maxExtractTotalBytes   = 256 << 20 // 256 MB
	maxExtractFileBytes    = 128 << 20 // 128 MB
)

func downloadLatest(bin string) string {
	apiClient := &http.Client{Timeout: 30 * time.Second}
	respAPI, err := apiClient.Get("https://api.github.com/repos/Ning0v0/NPS_Rebuild/releases/latest")
	if err != nil {
		log.Fatal(err.Error())
	}
	defer respAPI.Body.Close()
	if respAPI.StatusCode != http.StatusOK {
		log.Fatalf("unexpected GitHub API status: %s", respAPI.Status)
	}
	b, err := io.ReadAll(io.LimitReader(respAPI.Body, maxReleaseAPIBytes+1))
	if err != nil {
		log.Fatal(err)
	}
	if len(b) > maxReleaseAPIBytes {
		log.Fatal("release API response too large")
	}
	rl := new(release)
	if err := json.Unmarshal(b, rl); err != nil {
		log.Fatal(err)
	}
	version := rl.TagName
	if version == "" {
		log.Fatal("latest release tag is empty")
	}
	fmt.Println("the latest version is", version)
	filename := runtime.GOOS + "_" + runtime.GOARCH + "_" + bin + ".tar.gz"
	downloadUrl := fmt.Sprintf("https://github.com/Ning0v0/NPS_Rebuild/releases/download/%s/%s", version, filename)
	fmt.Println("download package from ", downloadUrl)
	dlClient := &http.Client{Timeout: 5 * time.Minute}
	resp, err := dlClient.Get(downloadUrl)
	if err != nil {
		log.Fatal(err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("unexpected download status: %s", resp.Status)
	}
	archiveBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseArchiveBytes+1))
	if err != nil {
		log.Fatal(err)
	}
	if len(archiveBytes) > maxReleaseArchiveBytes {
		log.Fatal("release archive exceeds maximum allowed size")
	}
	if err := verifyReleaseChecksum(apiClient, version, filename, archiveBytes); err != nil {
		log.Fatalf("release checksum verification failed: %v", err)
	}
	destDir, err := os.MkdirTemp("", "nps-update-*")
	if err != nil {
		log.Fatal(err)
	}
	if err := extractTarGzSafely(bytes.NewReader(archiveBytes), destDir); err != nil {
		_ = os.RemoveAll(destDir)
		log.Fatal(err)
	}
	return destDir
}

// extractTarGzSafely unpacks a .tar.gz stream into destDir while blocking
// tar-slip path traversal, symlinks/hardlinks, and decompression bombs.
func extractTarGzSafely(r io.Reader, destDir string) error {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gzr.Close()

	cleanDest := filepath.Clean(destDir)
	tr := tar.NewReader(gzr)
	var totalWritten int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Name == "" || hdr.Name == "." || hdr.Name == "./" {
			continue
		}
		targetPath := filepath.Clean(filepath.Join(cleanDest, hdr.Name))
		if targetPath != cleanDest && !strings.HasPrefix(targetPath, cleanDest+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path detected: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > maxExtractFileBytes {
				return fmt.Errorf("archive entry %s exceeds size limit", hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0755
			if mode == 0 {
				mode = 0644
			}
			f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			remaining := maxExtractTotalBytes - totalWritten
			limit := int64(maxExtractFileBytes)
			if remaining < limit {
				limit = remaining
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, limit+1))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n > limit {
				return fmt.Errorf("archive extraction exceeded maximum allowed size")
			}
			totalWritten += n
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("unsafe link entry rejected in archive: %s", hdr.Name)
		default:
			continue
		}
	}
	return nil
}

func verifyReleaseChecksum(client *http.Client, version, filename string, data []byte) error {
	checksumURL := fmt.Sprintf("https://github.com/Ning0v0/NPS_Rebuild/releases/download/%s/checksums.txt", version)
	resp, err := client.Get(checksumURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("checksums.txt unavailable (status %s); refusing unverified update", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseAPIBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxReleaseAPIBytes {
		return errors.New("checksums.txt exceeds maximum size")
	}
	var expected string
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == filename {
			expected = strings.ToLower(fields[0])
			break
		}
	}
	if expected == "" {
		return fmt.Errorf("checksum entry for %s not found in checksums.txt", filename)
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if actual != expected {
		return fmt.Errorf("sha256 mismatch for %s: got %s want %s", filename, actual, expected)
	}
	return nil
}

func copyStaticFile(srcPath, bin string) string {
	path := common.GetInstallPath()
	if bin == "nps" {
		//复制文件到对应目录
		if err := CopyDir(filepath.Join(srcPath, "web", "views"), filepath.Join(path, "web", "views")); err != nil {
			log.Fatalln(err)
		}
		chMod(filepath.Join(path, "web", "views"), 0755)
		if err := CopyDir(filepath.Join(srcPath, "web", "static"), filepath.Join(path, "web", "static")); err != nil {
			log.Fatalln(err)
		}
		chMod(filepath.Join(path, "web", "static"), 0755)
	}
	binPath, _ := filepath.Abs(os.Args[0])
	if !common.IsWindows() {
		updateDest := "/usr/bin/" + bin + "-update"
		if _, err := copyFile(filepath.Join(srcPath, bin), "/usr/bin/"+bin); err != nil {
			if _, err := copyFile(filepath.Join(srcPath, bin), "/usr/local/bin/"+bin); err != nil {
				log.Fatalln(err)
			}
			binPath = "/usr/local/bin/" + bin
			updateDest = "/usr/local/bin/" + bin + "-update"
		} else {
			binPath = "/usr/bin/" + bin
		}
		if _, err := copyFile(filepath.Join(srcPath, bin), updateDest); err != nil {
			log.Fatalln(err)
		}
		chMod(updateDest, 0755)
	} else {
		if _, err := copyFile(filepath.Join(srcPath, bin+".exe"), filepath.Join(common.GetAppPath(), bin+"-update.exe")); err != nil {
			log.Fatalln(err)
		}
		if _, err := copyFile(filepath.Join(srcPath, bin+".exe"), filepath.Join(common.GetAppPath(), bin+".exe")); err != nil {
			log.Fatalln(err)
		}
	}
	chMod(binPath, 0755)
	return binPath
}

func InstallNpc() {
	path := common.GetInstallPath()
	if !common.FileExists(path) {
		err := os.Mkdir(path, 0755)
		if err != nil {
			log.Fatal(err)
		}
	}
	copyStaticFile(common.GetAppPath(), "npc")
}

func InstallNps() string {
	path := common.GetInstallPath()
	if common.FileExists(path) {
		MkidrDirAll(path, "web/static", "web/views")
	} else {
		MkidrDirAll(path, "conf", "web/static", "web/views")
		// not copy config if the config file is exist
		if err := CopyDir(filepath.Join(common.GetAppPath(), "conf"), filepath.Join(path, "conf")); err != nil {
			log.Fatalln(err)
		}
		chMod(filepath.Join(path, "conf"), 0750)
		_ = filepath.Walk(filepath.Join(path, "conf"), func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil && !info.IsDir() {
				chMod(p, 0600)
			}
			return nil
		})
	}
	binPath := copyStaticFile(common.GetAppPath(), "nps")
	log.Println("install ok!")
	log.Println("Static files and configuration files in the current directory will be useless")
	log.Println("The new configuration file is located in", path, "you can edit them")
	if !common.IsWindows() {
		log.Println(`You can start with:
nps start|stop|restart|uninstall|update or nps-update update
anywhere!`)
	} else {
		log.Println(`You can copy executable files to any directory and start working with:
nps.exe start|stop|restart|uninstall|update or nps-update.exe update
now!`)
	}
	chMod(common.GetLogPath(), 0640)
	return binPath
}
func MkidrDirAll(path string, v ...string) {
	for _, item := range v {
		if err := os.MkdirAll(filepath.Join(path, item), 0755); err != nil {
			log.Fatalf("Failed to create directory %s error:%s", path, err.Error())
		}
	}
}

func CopyDir(srcPath string, destPath string) error {
	//检测目录正确性
	if srcInfo, err := os.Stat(srcPath); err != nil {
		fmt.Println(err.Error())
		return err
	} else {
		if !srcInfo.IsDir() {
			e := errors.New("SrcPath is not the right directory!")
			return e
		}
	}
	if destInfo, err := os.Stat(destPath); err != nil {
		return err
	} else {
		if !destInfo.IsDir() {
			e := errors.New("DestInfo is not the right directory!")
			return e
		}
	}
	cleanDestRoot := filepath.Clean(destPath)
	err := filepath.Walk(srcPath, func(path string, f os.FileInfo, err error) error {
		if f == nil {
			return err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil // never follow symlinks from extracted archives
		}
		if !f.IsDir() {
			rel, relErr := filepath.Rel(srcPath, path)
			if relErr != nil {
				return relErr
			}
			destNewPath := filepath.Clean(filepath.Join(cleanDestRoot, rel))
			if !strings.HasPrefix(destNewPath, cleanDestRoot+string(filepath.Separator)) {
				return fmt.Errorf("unsafe path traversal detected: %s", rel)
			}
			log.Println("copy file ::" + path + " to " + destNewPath)
			if _, copyErr := copyFile(path, destNewPath); copyErr != nil {
				return copyErr
			}
			if !common.IsWindows() {
				chMod(destNewPath, 0644)
			}
		}
		return nil
	})
	return err
}

// copyFile creates parent directories with 0755 and copies src to dest atomically.
func copyFile(src, dest string) (w int64, err error) {
	srcFile, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer srcFile.Close()

	destDir := filepath.Dir(dest)
	if err = os.MkdirAll(destDir, 0755); err != nil {
		return 0, err
	}
	tmpFile, err := os.CreateTemp(destDir, ".tmp-*")
	if err != nil {
		return 0, err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if srcInfo, statErr := srcFile.Stat(); statErr == nil && srcInfo.Mode().Perm() != 0 {
		if chmodErr := tmpFile.Chmod(srcInfo.Mode().Perm()); chmodErr != nil && !common.IsWindows() {
			_ = tmpFile.Close()
			return 0, chmodErr
		}
	}
	if w, err = io.Copy(tmpFile, srcFile); err != nil {
		_ = tmpFile.Close()
		return 0, err
	}
	if err = tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return 0, err
	}
	if err = tmpFile.Close(); err != nil {
		return 0, err
	}
	if err = os.Rename(tmpPath, dest); err != nil {
		// On Windows a running target binary cannot be overwritten directly,
		// so rename it to a temporary .old backup before swapping in the new file.
		if common.IsWindows() {
			oldPath := dest + ".old"
			_ = os.Remove(oldPath)
			if _, statErr := os.Stat(dest); statErr == nil {
				if moveErr := os.Rename(dest, oldPath); moveErr == nil {
					if retryErr := os.Rename(tmpPath, dest); retryErr == nil {
						cleanup = false
						_ = os.Remove(oldPath)
						return w, nil
					} else {
						_ = os.Rename(oldPath, dest)
						err = retryErr
					}
				}
			}
		}
		return 0, err
	}
	cleanup = false
	return w, nil
}

// 检测文件夹路径时候存在
func pathExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func chMod(name string, mode os.FileMode) {
	if !common.IsWindows() {
		os.Chmod(name, mode)
	}
}
