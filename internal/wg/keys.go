// Package wg generates WireGuard keys and configurations, allocates
// addresses and drives the WireGuard (or AmneziaWG) device.
package wg

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"golang.org/x/crypto/curve25519"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// KeyLen is the length of WireGuard keys in bytes.
const KeyLen = 32

// KeyPair is a Curve25519 key pair encoded as base64.
type KeyPair struct {
	Private string
	Public  string
}

// GenerateKeyPair creates a new private/public key pair.
func GenerateKeyPair() (KeyPair, error) {
	priv := secure.RandomBytes(KeyLen)
	// clamp per RFC 7748 (matches `wg genkey`)
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		Private: base64.StdEncoding.EncodeToString(priv),
		Public:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// PublicKey derives the public key of a base64 private key.
func PublicKey(private string) (string, error) {
	priv, err := decodeKey(private)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// GeneratePresharedKey returns a random 256-bit preshared key.
func GeneratePresharedKey() string {
	return base64.StdEncoding.EncodeToString(secure.RandomBytes(KeyLen))
}

// DerivePresharedKey derives the preshared key a client uses at one
// location from its own preshared key. Each location gets a different key,
// and none of them reveals the client's key or another location's.
func DerivePresharedKey(psk, location string) (string, error) {
	k, err := decodeKey(psk)
	if err != nil {
		return "", err
	}
	out, err := hkdf.Key(sha256.New, k, nil, "wireguard-simpleui location psk v1\x00"+location, KeyLen)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

// ErrInvalidKey is returned for malformed keys.
var ErrInvalidKey = errors.New("wg: invalid key")

// ValidKey reports whether s is a canonical base64 encoded 32 byte key that
// is not all zeros.
func ValidKey(s string) bool {
	_, err := decodeKey(s)
	return err == nil
}

func decodeKey(s string) ([]byte, error) {
	if len(s) != 44 {
		return nil, ErrInvalidKey
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != KeyLen {
		return nil, ErrInvalidKey
	}
	zero := true
	for _, v := range b {
		if v != 0 {
			zero = false
			break
		}
	}
	if zero {
		return nil, ErrInvalidKey
	}
	// Re-encode to reject non-canonical encodings.
	if base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrInvalidKey
	}
	return b, nil
}
