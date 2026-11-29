package crypt

import (
	"bytes"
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
