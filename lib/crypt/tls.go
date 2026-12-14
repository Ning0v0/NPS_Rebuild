package crypt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	tlsMu                 sync.RWMutex
	cert                  tls.Certificate
	clientRootCAs         *x509.CertPool
	clientSrvName         string
	verifyServerTLS       bool
	clientCertFingerprint string
)

func InitTls() {
	c, k, err := generateKeyPair("NPS Org")
	if err == nil {
		var pair tls.Certificate
		pair, err = tls.X509KeyPair(c, k)
		if err == nil {
			tlsMu.Lock()
			cert = pair
			tlsMu.Unlock()
		}
	}
	if err != nil {
		log.Fatalln("Error initializing crypto certs", err)
	}
}

// InitTlsFromFiles loads a persistent server TLS certificate for crypt=true tunnels.
// If either path is empty, falls back to InitTls() ephemeral self-signed cert.
func InitTlsFromFiles(certPath, keyPath string) error {
	if certPath == "" || keyPath == "" {
		InitTls()
		return nil
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	tlsMu.Lock()
	cert = pair
	tlsMu.Unlock()
	return nil
}

// IsClientTlsVerifyEnabled reports whether strict CA or certificate fingerprint verification is active for crypt=true tunnels.
func IsClientTlsVerifyEnabled() bool {
	tlsMu.RLock()
	v := verifyServerTLS || clientCertFingerprint != ""
	tlsMu.RUnlock()
	return v
}

// NormalizeCertFingerprint validates and normalizes a SHA-256 certificate fingerprint
// (accepting optional "sha256:" prefix, colons, spaces, and mixed hex case).
func NormalizeCertFingerprint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	s = strings.ToLower(s)
	if len(s) != 64 {
		return "", errors.New("tls_cert_fingerprint must be a 64-character SHA-256 hex digest")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", errors.New("tls_cert_fingerprint contains invalid hex characters")
	}
	return s, nil
}

// InitClientTlsFingerprint enables SHA-256 certificate pinning for crypt=true client connections.
// Passing an empty string clears fingerprint pinning.
func InitClientTlsFingerprint(fingerprint string) error {
	norm, err := NormalizeCertFingerprint(fingerprint)
	if err != nil {
		return err
	}
	tlsMu.Lock()
	clientCertFingerprint = norm
	tlsMu.Unlock()
	return nil
}

// GetServerCertFingerprint returns the lowercase SHA-256 hex digest of the active server TLS certificate.
func GetServerCertFingerprint() string {
	tlsMu.RLock()
	srvCert := cert
	tlsMu.RUnlock()
	if len(srvCert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(srvCert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// EffectiveTLSServerName returns explicitName if non-empty, or extracts the host from serverAddr.
func EffectiveTLSServerName(explicitName, serverAddr string) string {
	if s := strings.TrimSpace(explicitName); s != "" {
		return s
	}
	if serverAddr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(serverAddr); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(serverAddr, "[]")
}

// InitClientTls enables strict server TLS certificate verification using caCertPath
// (and optional serverName) so crypt=true tunnels defeat active MITM attacks.
// Passing an empty caCertPath resets CA and fingerprint verification to default compatibility mode.
func InitClientTls(caCertPath, serverName string) error {
	if caCertPath == "" {
		tlsMu.Lock()
		clientRootCAs = nil
		clientSrvName = ""
		verifyServerTLS = false
		clientCertFingerprint = ""
		tlsMu.Unlock()
		return nil
	}
	pemBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("failed to parse CA certificate PEM")
	}
	tlsMu.Lock()
	clientRootCAs = pool
	clientSrvName = serverName
	verifyServerTLS = true
	tlsMu.Unlock()
	return nil
}

func NewTlsServerConn(conn net.Conn) net.Conn {
	tlsMu.RLock()
	srvCert := cert
	tlsMu.RUnlock()
	config := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		MinVersion:   tls.VersionTLS12,
	}
	return tls.Server(conn, config)
}

func NewTlsClientConn(conn net.Conn) net.Conn {
	tlsMu.RLock()
	verify := verifyServerTLS
	roots := clientRootCAs
	srvName := clientSrvName
	fp := clientCertFingerprint
	tlsMu.RUnlock()

	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	verifyFP := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("server presented no TLS certificate")
		}
		sum := sha256.Sum256(rawCerts[0])
		actual := hex.EncodeToString(sum[:])
		if !ConstantTimeEqual(actual, fp) {
			return errors.New("server TLS certificate fingerprint mismatch")
		}
		return nil
	}
	if verify && fp != "" {
		conf.RootCAs = roots
		conf.ServerName = srvName
		conf.InsecureSkipVerify = false
		conf.VerifyPeerCertificate = verifyFP
	} else if verify {
		conf.RootCAs = roots
		conf.ServerName = srvName
		conf.InsecureSkipVerify = false
	} else if fp != "" {
		// Pinning mode: skip CA/hostname verification for self-signed server certs,
		// and enforce exact SHA-256 leaf certificate fingerprint match.
		conf.InsecureSkipVerify = true
		conf.VerifyPeerCertificate = verifyFP
	} else {
		// Backward-compatible default when server uses ephemeral self-signed InitTls cert
		conf.InsecureSkipVerify = true
	}
	return tls.Client(conn, conf)
}

func generateKeyPair(CommonName string) (rawCert, rawKey []byte, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return
	}
	validFor := time.Hour * 24 * 365 * 10
	notBefore := time.Now()
	notAfter := notBefore.Add(validFor)
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return
	}
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"NPS Rebuild"},
			CommonName:   CommonName,
			Country:      []string{"US"},
		},
		DNSNames:              []string{"localhost"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return
	}

	rawCert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	rawKey = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return
}

// EnsureWebTLSCert loads an existing TLS certificate/key pair from certPath and keyPath,
// or generates a self-signed ECDSA P-256 certificate when missing/unreadable.
// Returns (cert, generated, err). When generated is true, it best-effort persists the pair
// to disk (with 0600 key permissions) and still succeeds in-memory if disk is read-only.
func EnsureWebTLSCert(certPath, keyPath string, hosts []string) (tls.Certificate, bool, error) {
	if certPath != "" && keyPath != "" {
		if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			return pair, false, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, false, err
	}

	dnsSeen := map[string]bool{"localhost": true}
	ipSeen := map[string]bool{"127.0.0.1": true, "::1": true}
	dnsNames := []string{"localhost"}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}

	for _, raw := range hosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if hostPart, _, splitErr := net.SplitHostPort(h); splitErr == nil && hostPart != "" {
			h = hostPart
		}
		h = strings.Trim(h, "[]")
		if ip := net.ParseIP(h); ip != nil {
			if !ip.IsUnspecified() && !ipSeen[ip.String()] {
				ipSeen[ip.String()] = true
				ips = append(ips, ip)
			}
		} else if !dnsSeen[h] {
			dnsSeen[h] = true
			dnsNames = append(dnsNames, h)
		}
	}

	if addrs, addrErr := net.InterfaceAddrs(); addrErr == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsUnspecified() {
				ipStr := ipNet.IP.String()
				if !ipSeen[ipStr] {
					ipSeen[ipStr] = true
					ips = append(ips, ipNet.IP)
				}
			}
		}
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"NPS Rebuild"},
			CommonName:   "NPS Web Admin",
		},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, false, err
	}

	if certPath != "" && keyPath != "" {
		_ = os.MkdirAll(filepath.Dir(certPath), 0755)
		_ = os.MkdirAll(filepath.Dir(keyPath), 0755)
		_ = writeFileAtomicPerm(certPath, certPEM, 0644)
		_ = writeFileAtomicPerm(keyPath, keyPEM, 0600)
	}
	return pair, true, nil
}

func writeFileAtomicPerm(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
