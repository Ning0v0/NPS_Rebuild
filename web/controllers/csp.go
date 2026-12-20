package controllers

import (
	"crypto/rand"
	"encoding/base64"

	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	beecontext "github.com/beego/beego/v2/server/web/context"
)

const CSPNonceContextKey = "csp_nonce"

// GenerateCSPNonce returns a cryptographically random base64 CSP nonce.
func GenerateCSPNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return crypt.GetRandomString(22)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

// BuildCSPHeader formats the Content-Security-Policy header value with a per-request script nonce.
func BuildCSPHeader(nonce string) string {
	return "default-src 'self'; script-src 'self' 'nonce-" + nonce + "'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
}

// GetCSPNonce returns the request's CSP nonce, generating and attaching one if absent.
func GetCSPNonce(ctx *beecontext.Context) string {
	if ctx == nil || ctx.Input == nil {
		return GenerateCSPNonce()
	}
	if v, ok := ctx.Input.GetData(CSPNonceContextKey).(string); ok && v != "" {
		return v
	}
	nonce := GenerateCSPNonce()
	ctx.Input.SetData(CSPNonceContextKey, nonce)
	if ctx.Output != nil {
		ctx.Output.Header("Content-Security-Policy", BuildCSPHeader(nonce))
	}
	return nonce
}
