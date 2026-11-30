package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	if err := verifyReleaseChecksum(client, "v0.0.0", "linux_amd64_server.tar.gz", payload); err == nil {
		t.Fatal("expected missing checksums.txt (404) to fail closed")
	}
}

func makeTarGz(t *testing.T, entries []struct {
	name     string
	typeflag byte
	body     string
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Mode:     0644,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader %s: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("Write %s: %v", e.name, err)
			}
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func TestExtractTarGzSafelyBlocksTraversalAndSymlinks(t *testing.T) {
	// 1. Valid archive extracts cleanly
	valid := makeTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "web/static/test.txt", typeflag: tar.TypeReg, body: "hello-safe"},
	})
	dest1 := t.TempDir()
	if err := extractTarGzSafely(bytes.NewReader(valid), dest1); err != nil {
		t.Fatalf("expected valid tar.gz to succeed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest1, "web", "static", "test.txt"))
	if err != nil || string(got) != "hello-safe" {
		t.Fatalf("unexpected extracted content: %q (%v)", string(got), err)
	}

	// 2. Tar-slip traversal rejected
	traversal := makeTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "../../evil.txt", typeflag: tar.TypeReg, body: "pwned"},
	})
	if err := extractTarGzSafely(bytes.NewReader(traversal), t.TempDir()); err == nil {
		t.Fatal("expected tar-slip traversal archive to be rejected")
	}

	// 3. Symlink entry rejected
	symlink := makeTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "evil_link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	if err := extractTarGzSafely(bytes.NewReader(symlink), t.TempDir()); err == nil {
		t.Fatal("expected symlink archive entry to be rejected")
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
