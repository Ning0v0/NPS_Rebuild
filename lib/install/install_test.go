package install

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVerifyReleaseChecksum(t *testing.T) {
	payload := []byte("fake release archive payload")
	sum := sha256.Sum256(payload)
	goodHex := hex.EncodeToString(sum[:])

	// Validate parsing/matching behavior against a local test server via custom Transport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Ning0v0/NPS_Rebuild/releases/download/v1.0.0/checksums.txt":
			_, _ = w.Write([]byte(goodHex + "  linux_amd64_server.tar.gz\n"))
		case "/Ning0v0/NPS_Rebuild/releases/download/v1.0.1/checksums.txt":
			_, _ = w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000  linux_amd64_server.tar.gz\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: rewriteHostTransport{target: srv.URL, base: srv.Client().Transport},
	}

	if err := verifyReleaseChecksum(client, "v1.0.0", "linux_amd64_server.tar.gz", payload); err != nil {
		t.Fatalf("expected valid checksum to pass, got %v", err)
	}
	if err := verifyReleaseChecksum(client, "v1.0.1", "linux_amd64_server.tar.gz", payload); err == nil {
		t.Fatal("expected mismatched checksum to fail")
	}
	if err := verifyReleaseChecksum(client, "v0.0.0", "linux_amd64_server.tar.gz", payload); err != nil {
		t.Fatalf("expected missing checksums.txt to fall back cleanly, got %v", err)
	}
}

type rewriteHostTransport struct {
	target string
	base   http.RoundTripper
}

func (t rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	newReq, err := http.NewRequestWithContext(req.Context(), req.Method, t.target+req.URL.Path, req.Body)
	if err != nil {
		return nil, err
	}
	newReq.Header = clone.Header
	return t.base.RoundTrip(newReq)
}
