package crypt

import (
	"bytes"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAesRoundTripAndMalformed(t *testing.T) {
	key := []byte("0123456789abcdef")
	plain := []byte("hello-nps-rebuild-secret")

	ct, err := AesEncrypt(plain, key)
	if err != nil {
		t.Fatalf("AesEncrypt failed: %v", err)
	}
	pt, err := AesDecrypt(ct, key)
	if err != nil {
		t.Fatalf("AesDecrypt failed: %v", err)
	}
	if !bytes.Equal(pt, plain) {
		t.Fatalf("plaintext mismatch: got %q want %q", pt, plain)
	}

	// Empty ciphertext must return error, not panic
	if _, err := AesDecrypt([]byte{}, key); err == nil {
		t.Fatal("expected error for empty ciphertext")
	}

	// Non-block-aligned ciphertext must return error, not panic
	if _, err := AesDecrypt([]byte("short"), key); err == nil {
		t.Fatal("expected error for unaligned ciphertext")
	}

	// Corrupted padding must return error
	bad := append([]byte(nil), ct...)
	bad[len(bad)-1] ^= 0xff
	if _, err := AesDecrypt(bad, key); err == nil {
		t.Fatal("expected error for corrupted padding")
	}
}

func TestPKCS5UnPaddingBounds(t *testing.T) {
	if err, _ := PKCS5UnPadding(nil); err == nil {
		t.Fatal("expected error on nil slice")
	}
	if err, _ := PKCS5UnPadding([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error on non-block length")
	}
	zeroPad := make([]byte, 16)
	if err, _ := PKCS5UnPadding(zeroPad); err == nil {
		t.Fatal("expected error on zero padding byte")
	}
	overPad := make([]byte, 16)
	overPad[15] = 17
	if err, _ := PKCS5UnPadding(overPad); err == nil {
		t.Fatal("expected error on oversized padding byte")
	}
}

func TestGetRandomString(t *testing.T) {
	a := GetRandomString(16)
	b := GetRandomString(16)
	if len(a) != 16 || len(b) != 16 {
		t.Fatalf("unexpected lengths: %d, %d", len(a), len(b))
	}
	if a == b {
		t.Fatalf("expected distinct random strings, got %q", a)
	}
	if GetRandomString(0) != "" {
		t.Fatal("expected empty string for length 0")
	}
}

func TestPasswordHashingAndLegacyFallback(t *testing.T) {
	hash, err := HashPassword("my-strong-pass")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if hash == "my-strong-pass" {
		t.Fatal("hash must not equal plaintext")
	}
	if !CheckPassword(hash, "my-strong-pass") {
		t.Fatal("expected bcrypt password check to succeed")
	}
	if CheckPassword(hash, "wrong-pass") {
		t.Fatal("expected bcrypt password check to fail on wrong password")
	}
	if !CheckPassword("legacy-plain", "legacy-plain") {
		t.Fatal("expected legacy plaintext fallback to succeed")
	}
	if CheckPassword("legacy-plain", "other") {
		t.Fatal("expected legacy plaintext fallback to fail on mismatch")
	}
}

func TestClientHelloUnmarshalRejectsMalformed(t *testing.T) {
	m := new(ClientHelloMsg)
	// Wrong handshake type (0x02 ServerHello instead of 0x01 ClientHello)
	badType := make([]byte, 50)
	badType[0] = 2
	badType[3] = 46
	if m.Unmarshal(badType) {
		t.Fatal("expected non-ClientHello handshake to be rejected")
	}
	// Truncated message length > buffer
	badLen := make([]byte, 50)
	badLen[0] = 1
	badLen[2] = 0xff
	if m.Unmarshal(badLen) {
		t.Fatal("expected oversized handshake length to be rejected")
	}
}

func TestHmacSha256AndStrictClientTLSVerification(t *testing.T) {
	sig1 := HmacSha256("secret", "1700000000\nPOST\n/client/list")
	sig2 := HmacSha256("secret", "1700000000\nPOST\n/client/del")
	if len(sig1) != 64 || sig1 == sig2 {
		t.Fatalf("unexpected HMAC-SHA256 outputs: %q vs %q", sig1, sig2)
	}

	tmp := t.TempDir()
	rawCert, rawKey, err := generateKeyPair("localhost")
	if err != nil {
		t.Fatalf("generateKeyPair: %v", err)
	}
	certPath := filepath.Join(tmp, "srv.pem")
	keyPath := filepath.Join(tmp, "srv.key")
	if err := os.WriteFile(certPath, rawCert, 0600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, rawKey, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	if err := InitTlsFromFiles(certPath, keyPath); err != nil {
		t.Fatalf("InitTlsFromFiles: %v", err)
	}
	if err := InitClientTls(certPath, "localhost"); err != nil {
		t.Fatalf("InitClientTls: %v", err)
	}
	defer func() { _ = InitClientTls("", "") }()

	// Valid cert matches pinned CA -> handshake succeeds
	c1, c2 := net.Pipe()
	srv := NewTlsServerConn(c1).(*tls.Conn)
	cli := NewTlsClientConn(c2).(*tls.Conn)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Handshake()
	}()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("expected verified TLS handshake to succeed: %v", err)
	}
	_ = cli.Close()
	_ = srv.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}

	// Wrong server cert (simulated MITM) must be rejected by strict client verification
	InitTls() // regenerate a different untrusted cert on server
	c3, c4 := net.Pipe()
	srvBad := NewTlsServerConn(c3).(*tls.Conn)
	cliStrict := NewTlsClientConn(c4).(*tls.Conn)
	go func() {
		_ = srvBad.Handshake()
		_ = srvBad.Close()
	}()
	if err := cliStrict.Handshake(); err == nil {
		t.Fatal("expected strict TLS client to reject untrusted MITM certificate")
	}
	_ = cliStrict.Close()
}

func TestEnsureWebTLSCertAndEffectiveServerName(t *testing.T) {
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "sub", "server.pem")
	keyPath := filepath.Join(tmp, "sub", "server.key")

	cert1, gen1, err := EnsureWebTLSCert(certPath, keyPath, []string{"nps.example.com:8080", "192.168.1.10"})
	if err != nil || !gen1 {
		t.Fatalf("expected generated web TLS cert, got gen=%v err=%v", gen1, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 key permissions, got %v", info.Mode().Perm())
	}
	cert2, gen2, err := EnsureWebTLSCert(certPath, keyPath, nil)
	if err != nil || gen2 {
		t.Fatalf("expected second call to reload existing cert, got gen=%v err=%v", gen2, err)
	}
	if !bytes.Equal(cert1.Certificate[0], cert2.Certificate[0]) {
		t.Fatal("reloaded certificate did not match generated certificate")
	}

	if got := EffectiveTLSServerName("", "nps.example.com:8024"); got != "nps.example.com" {
		t.Fatalf("expected host nps.example.com, got %q", got)
	}
	if got := EffectiveTLSServerName("override.local", "nps.example.com:8024"); got != "override.local" {
		t.Fatalf("expected override.local, got %q", got)
	}
}

func TestCertFingerprintPinningAndAesGcm(t *testing.T) {
	if _, err := NormalizeCertFingerprint("not-hex"); err == nil {
		t.Fatal("expected error for invalid fingerprint")
	}
	rawCert, rawKey, err := generateKeyPair("pin.example.test")
	if err != nil {
		t.Fatalf("generateKeyPair: %v", err)
	}
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "pin.pem")
	keyPath := filepath.Join(tmp, "pin.key")
	_ = os.WriteFile(certPath, rawCert, 0600)
	_ = os.WriteFile(keyPath, rawKey, 0600)
	if err := InitTlsFromFiles(certPath, keyPath); err != nil {
		t.Fatalf("InitTlsFromFiles: %v", err)
	}
	fp := GetServerCertFingerprint()
	if len(fp) != 64 {
		t.Fatalf("expected 64-char hex fingerprint, got %q", fp)
	}
	// Accept formatted SHA-256:XX:YY... notation
	var colonFP string
	for i := 0; i < len(fp); i += 2 {
		if i > 0 {
			colonFP += ":"
		}
		colonFP += fp[i : i+2]
	}
	if err := InitClientTlsFingerprint("SHA256:" + colonFP); err != nil {
		t.Fatalf("InitClientTlsFingerprint: %v", err)
	}
	defer func() { _ = InitClientTls("", "") }()
	if !IsClientTlsVerifyEnabled() {
		t.Fatal("expected IsClientTlsVerifyEnabled() == true when fingerprint is pinned")
	}

	c1, c2 := net.Pipe()
	srv := NewTlsServerConn(c1).(*tls.Conn)
	cli := NewTlsClientConn(c2).(*tls.Conn)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("expected pinned fingerprint handshake to succeed: %v", err)
	}
	_ = cli.Close()
	_ = srv.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake error: %v", err)
	}

	// Mismatched server cert must fail fingerprint pinning
	InitTls()
	c3, c4 := net.Pipe()
	srvBad := NewTlsServerConn(c3).(*tls.Conn)
	cliBad := NewTlsClientConn(c4).(*tls.Conn)
	go func() {
		_ = srvBad.Handshake()
		_ = srvBad.Close()
	}()
	if err := cliBad.Handshake(); err == nil {
		t.Fatal("expected fingerprint-pinned TLS client to reject mismatched cert")
	}
	_ = cliBad.Close()

	// AES-GCM round-trip, unique nonce, and tamper rejection
	key := []byte("0123456789abcdef0123456789abcdef")
	plain := []byte("nps-authenticated-secret-key")
	ct1, err := AesGcmEncrypt(plain, key)
	if err != nil {
		t.Fatalf("AesGcmEncrypt 1: %v", err)
	}
	ct2, err := AesGcmEncrypt(plain, key)
	if err != nil {
		t.Fatalf("AesGcmEncrypt 2: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected distinct random nonces for repeated AesGcmEncrypt calls")
	}
	pt, err := AesGcmDecrypt(ct1, key)
	if err != nil || !bytes.Equal(pt, plain) {
		t.Fatalf("AesGcmDecrypt failed: got %q err=%v", pt, err)
	}
	tampered := append([]byte(nil), ct1...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := AesGcmDecrypt(tampered, key); err == nil {
		t.Fatal("expected AesGcmDecrypt to reject tampered ciphertext")
	}
	if _, err := AesGcmDecrypt([]byte("short"), key); err == nil {
		t.Fatal("expected AesGcmDecrypt to reject truncated ciphertext")
	}
}
