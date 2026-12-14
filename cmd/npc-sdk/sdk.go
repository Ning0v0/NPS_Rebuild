package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"sync"
	"unsafe"

	"github.com/Ning0v0/NPS_Rebuild/client"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/beego/beego/v2/core/logs"
)

var (
	sdkMu sync.Mutex
	cl    *client.TRPClient
)

//export SetTLSCA
func SetTLSCA(caCertPath, serverName *C.char) int {
	if err := crypt.InitClientTls(C.GoString(caCertPath), C.GoString(serverName)); err != nil {
		return 0
	}
	return 1
}

//export SetTLSFingerprint
func SetTLSFingerprint(fingerprint *C.char) int {
	if err := crypt.InitClientTlsFingerprint(C.GoString(fingerprint)); err != nil {
		return 0
	}
	return 1
}

//export SetBridgeTLS
func SetBridgeTLS(enabled int) int {
	client.SetBridgeTLS(enabled != 0)
	return 1
}

//export StartClientByVerifyKey
func StartClientByVerifyKey(serverAddr, verifyKey, connType, proxyUrl *C.char) int {
	_ = logs.SetLogger("store")
	newCli := client.NewRPClient(C.GoString(serverAddr), C.GoString(verifyKey), C.GoString(connType), C.GoString(proxyUrl), nil, 60)
	sdkMu.Lock()
	oldCli := cl
	cl = newCli
	sdkMu.Unlock()
	if oldCli != nil {
		oldCli.Close()
	}
	newCli.Start()
	return 1
}

//export GetClientStatus
func GetClientStatus() int {
	return client.GetNowStatus()
}

//export CloseClient
func CloseClient() {
	sdkMu.Lock()
	oldCli := cl
	cl = nil
	sdkMu.Unlock()
	if oldCli != nil {
		oldCli.Close()
	}
}

//export Version
func Version() *C.char {
	return C.CString(version.VERSION)
}

//export Logs
func Logs() *C.char {
	return C.CString(common.GetLogMsg())
}

//export FreeString
func FreeString(str *C.char) {
	// Version() and Logs() return C.CString allocations; callers must hand
	// them back here so the memory is released with the same C runtime.
	C.free(unsafe.Pointer(str))
}

func main() {
	// Need a main function to make CGO compile package as C shared library
}
