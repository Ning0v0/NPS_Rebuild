package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// AesEncrypt encrypts data using AES-CBC with PKCS5 padding.
func AesEncrypt(origData, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	origData = PKCS5Padding(origData, blockSize)
	blockMode := cipher.NewCBCEncrypter(block, key[:blockSize])
	crypted := make([]byte, len(origData))
	blockMode.CryptBlocks(crypted, origData)
	return crypted, nil
}

// AesDecrypt decrypts AES-CBC encrypted data with strict PKCS5 padding validation.
func AesDecrypt(crypted, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	if len(crypted) == 0 || len(crypted)%blockSize != 0 {
		return nil, errors.New("invalid ciphertext length")
	}
	blockMode := cipher.NewCBCDecrypter(block, key[:blockSize])
	origData := make([]byte, len(crypted))
	blockMode.CryptBlocks(origData, crypted)
	err, origData = PKCS5UnPadding(origData)
	return origData, err
}

// PKCS5Padding pads plaintext to a multiple of blockSize without mutating caller's spare slice capacity.
func PKCS5Padding(ciphertext []byte, blockSize int) []byte {
	padding := blockSize - len(ciphertext)%blockSize
	out := make([]byte, len(ciphertext)+padding)
	copy(out, ciphertext)
	for i := len(ciphertext); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

// PKCS5UnPadding safely validates and removes PKCS5/PKCS7 padding.
func PKCS5UnPadding(origData []byte) (error, []byte) {
	length := len(origData)
	if length == 0 || length%aes.BlockSize != 0 {
		return errors.New("invalid padded data length"), nil
	}
	unpadding := int(origData[length-1])
	if unpadding < 1 || unpadding > aes.BlockSize || unpadding > length {
		return errors.New("invalid padding"), nil
	}
	var valid byte = 1
	for i := length - unpadding; i < length; i++ {
		valid &= byte(subtle.ConstantTimeByteEq(origData[i], byte(unpadding)))
	}
	if valid != 1 {
		return errors.New("invalid padding"), nil
	}
	return nil, origData[:(length - unpadding)]
}

// Md5 generates a 32-character lowercase hex MD5 digest.
func Md5(s string) string {
	h := md5.New()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

// HmacSha256 generates a lowercase hex HMAC-SHA256 signature.
func HmacSha256(secret, message string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

// GetRandomString generates a cryptographically random lowercase alphanumeric string.
func GetRandomString(l int) string {
	if l <= 0 {
		return ""
	}
	const charset = "0123456789abcdefghijklmnopqrstuvwxyz"
	max := big.NewInt(int64(len(charset)))
	result := make([]byte, l)
	for i := 0; i < l; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			// Fallback to reading random byte directly if rand.Int returns an error
			var b [1]byte
			_, _ = rand.Read(b[:])
			result[i] = charset[int(b[0])%len(charset)]
			continue
		}
		result[i] = charset[n.Int64()]
	}
	return string(result)
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// HashPassword hashes a plaintext password using bcrypt.
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// CheckPassword verifies a candidate password against a stored bcrypt hash or legacy plaintext password.
func CheckPassword(stored, candidate string) bool {
	if strings.HasPrefix(stored, "$2a$") || strings.HasPrefix(stored, "$2b$") || strings.HasPrefix(stored, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(candidate)) == nil
	}
	return ConstantTimeEqual(stored, candidate)
}
