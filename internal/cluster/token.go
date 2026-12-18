package cluster

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"
	"strings"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
)

// tokenPrefix starts every join token; the digit is its format version.
const tokenPrefix = "wgsjoin1."

// maxCert bounds the main server's certificate in a token.
const maxCert = 2048

// Token is a decoded join token: where the main server is, the secret that
// joins once, and the main server's certificate, the only one the worker
// will accept.
type Token struct {
	Address string
	Secret  []byte
	Cert    []byte // DER
}

// EncodeToken builds a join token.
func EncodeToken(address string, secret, cert []byte) (string, error) {
	if len(address) > 255 || !config.ValidHostPort(address, false) {
		return "", errors.New("cluster: invalid main server address")
	}
	if len(secret) != core.JoinSecretLen || len(cert) == 0 || len(cert) > maxCert {
		return "", errors.New("cluster: invalid token contents")
	}
	b := make([]byte, 0, 2+len(address)+len(secret)+len(cert))
	b = append(b, byte(len(address)))
	b = append(b, address...)
	b = append(b, secret...)
	b = append(b, cert...)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ErrToken is returned for a malformed join token.
var ErrToken = errors.New("cluster: this is not a valid join token")

// DecodeToken parses and checks a join token.
func DecodeToken(s string) (*Token, error) {
	s = strings.TrimSpace(s)
	raw, ok := strings.CutPrefix(s, tokenPrefix)
	if !ok || len(raw) > 4096 {
		return nil, ErrToken
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(b) < 1 {
		return nil, ErrToken
	}
	n := int(b[0])
	b = b[1:]
	if len(b) < n+core.JoinSecretLen+1 {
		return nil, ErrToken
	}
	t := &Token{Address: string(b[:n]), Secret: slices.Clone(b[n : n+core.JoinSecretLen]), Cert: slices.Clone(b[n+core.JoinSecretLen:])}
	if !config.ValidHostPort(t.Address, false) || len(t.Cert) > maxCert {
		return nil, ErrToken
	}
	cert, err := x509.ParseCertificate(t.Cert)
	if err != nil {
		return nil, ErrToken
	}
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok || !slices.Contains(cert.DNSNames, ServerName) {
		return nil, ErrToken
	}
	return t, nil
}
