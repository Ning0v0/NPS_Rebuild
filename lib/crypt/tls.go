package crypt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

var (
	tlsMu           sync.RWMutex
	cert            tls.Certificate
	clientRootCAs   *x509.CertPool
	clientSrvName   string
	verifyServerTLS bool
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

// InitClientTls enables strict server TLS certificate verification using caCertPath
// (and optional serverName) so crypt=true tunnels defeat active MITM attacks.
// Passing an empty caCertPath resets to default ephemeral-cert compatibility mode.
func InitClientTls(caCertPath, serverName string) error {
	if caCertPath == "" {
		tlsMu.Lock()
		clientRootCAs = nil
		clientSrvName = ""
		verifyServerTLS = false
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
	tlsMu.RUnlock()

	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if verify {
		conf.RootCAs = roots
		conf.ServerName = srvName
		conf.InsecureSkipVerify = false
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
