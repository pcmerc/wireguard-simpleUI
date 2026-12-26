// Package cluster connects worker servers to a main server: identities, join
// tokens, the main server's API for its workers and the worker itself.
//
// Trust works without certificate authorities. The main server has an
// Ed25519 key and a self-signed certificate; join tokens carry that
// certificate, and workers accept no other. A worker makes its own Ed25519
// key and self-signed certificate; when it joins with a token, the main
// server records the SHA-256 of its public key (the pin) and recognises it by
// that pin from then on. Both directions use TLS 1.3 with both certificates.
package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// ServerName is the name in the main server's certificate. Workers check it
// instead of a hostname, so the main server can move to another address.
const ServerName = "wireguard-simpleui-main"

// Identity is an Ed25519 key with its self-signed certificate.
type Identity struct {
	Key  ed25519.PrivateKey
	Cert []byte // DER
}

// The certificates are pinned, not trusted for their dates, but TLS checks
// them. So they do not go by the clock, which can be wrong at the first start:
// a certificate from a host that believed to be in 1970 has ended by now. A
// worker whose own clock is that wrong still trusts none.
var (
	certFrom = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	certTo   = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

// NewIdentity makes a key and certificate: for the main server (a TLS
// server certificate for ServerName) or for a worker (a client certificate).
func NewIdentity(main bool) (*Identity, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    certFrom,
		NotAfter:     certTo,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if main {
		tmpl.Subject = pkix.Name{CommonName: "wireguard-simpleUI main server"}
		tmpl.DNSNames = []string{ServerName}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		tmpl.Subject = pkix.Name{CommonName: "wireguard-simpleUI worker"}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return nil, err
	}
	return &Identity{Key: key, Cert: der}, nil
}

// check verifies that the certificate holds the key's public key.
func (id *Identity) check() error {
	if len(id.Key) != ed25519.PrivateKeySize {
		return errors.New("cluster: invalid key")
	}
	cert, err := x509.ParseCertificate(id.Cert)
	if err != nil {
		return fmt.Errorf("cluster: invalid certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(id.Key.Public()) {
		return errors.New("cluster: the certificate does not match the key")
	}
	return nil
}

// TLSCertificate returns the identity for a tls.Config.
func (id *Identity) TLSCertificate() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{id.Cert}, PrivateKey: id.Key}
}

// Pin returns the identity's pin.
func (id *Identity) Pin() string {
	cert, err := x509.ParseCertificate(id.Cert)
	if err != nil {
		return ""
	}
	return PinOf(cert)
}

// PinOf returns the hex SHA-256 of a certificate's public key.
func PinOf(cert *x509.Certificate) string {
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

// Settings that hold the main server's identity. The key is sealed with
// the master key; backups hold both, so a restored main server keeps its
// workers.
const (
	settingKey  = "cluster_key"
	settingCert = "cluster_cert"
	aadKey      = "cluster:key"
)

// Settings is the part of the store the main identity lives in.
type Settings interface {
	GetSetting(ctx context.Context, name string) (string, bool, error)
	AddSettings(ctx context.Context, vals map[string]string, unless ...string) (bool, error)
}

// LoadOrCreateMain returns the main server's identity, making it on first
// use. Servers that do so at the same moment go on with the same one: that
// which is stored.
func LoadOrCreateMain(ctx context.Context, st Settings, box *secure.Box) (*Identity, error) {
	if _, ok, err := st.GetSetting(ctx, settingKey); err != nil {
		return nil, err
	} else if !ok {
		id, err := NewIdentity(true)
		if err != nil {
			return nil, err
		}
		sealed, err := box.Seal(id.Key.Seed(), aadKey)
		if err != nil {
			return nil, err
		}
		if _, err := st.AddSettings(ctx, map[string]string{settingKey: sealed, settingCert: base64.StdEncoding.EncodeToString(id.Cert)}, settingKey); err != nil {
			return nil, err
		}
	}
	sealed, _, err := st.GetSetting(ctx, settingKey)
	if err != nil {
		return nil, err
	}
	seed, err := box.Open(sealed, aadKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("cluster: cannot decrypt the main server's key; is the secret key correct?")
	}
	certB64, ok, err := st.GetSetting(ctx, settingCert)
	if err != nil {
		return nil, err
	}
	der, derr := base64.StdEncoding.DecodeString(certB64)
	if !ok || derr != nil {
		return nil, errors.New("cluster: the main server's certificate is missing")
	}
	id := &Identity{Key: ed25519.NewKeyFromSeed(seed), Cert: der}
	if err := id.check(); err != nil {
		return nil, err
	}
	return id, nil
}

var _ Settings = (*store.Store)(nil)
