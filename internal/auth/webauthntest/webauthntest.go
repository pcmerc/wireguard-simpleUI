// Package webauthntest is a software passkey authenticator for tests: it
// answers the options of a WebAuthn ceremony, as a browser and an
// authenticator would, with ES256 keys and "none" attestation unless told
// otherwise.
package webauthntest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

var b64 = base64.RawURLEncoding

// Authenticator holds passkeys, one per account and site.
type Authenticator struct {
	// Origin is the page the browser reports the ceremony from.
	Origin string
	// RPID is the site the authenticator signs for; empty means the one
	// the options name (or, for a sign-in, its Origin's host name).
	RPID string
	// NoUV leaves the user-verified flag unset (a tap without a PIN).
	NoUV bool
	// Synced sets the backup flags (a synced passkey).
	Synced bool
	// Counting advances the signature counter on each use; otherwise it
	// stays 0, as synced passkeys keep it.
	Counting bool
	// Type overrides the client data type ("webauthn.create" or "webauthn.get").
	Type string
	// NewKey makes the key of a new passkey; nil makes an ES256 one.
	NewKey func() (crypto.Signer, error)
	// PublicKey, when set, is sent as the COSE public key of a new passkey
	// in place of its own.
	PublicKey []byte
	// Format and Statement are the attestation sent with a new passkey: a
	// format and a CBOR map; empty means none.
	Format    string
	Statement []byte

	Credentials []*Credential
}

// Credential is a passkey held by the authenticator.
type Credential struct {
	ID         []byte
	Key        crypto.Signer
	UserHandle []byte
	RPID       string
	Counter    uint32
}

// New returns an authenticator that reports origin.
func New(origin string) *Authenticator { return &Authenticator{Origin: origin} }

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		RPID string `json:"rpId"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	} `json:"publicKey"`
}

func (a *Authenticator) flags() byte {
	f := byte(0x01) // user present
	if !a.NoUV {
		f |= 0x04
	}
	if a.Synced {
		f |= 0x08 | 0x10
	}
	return f
}

func (a *Authenticator) clientData(typ, challenge string) []byte {
	if a.Type != "" {
		typ = a.Type
	}
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

// Create answers the options of a registration (the JSON a begin
// request returns) and returns the answer to post and the new passkey.
func (a *Authenticator) Create(opts []byte) ([]byte, *Credential, error) {
	var o options
	if err := json.Unmarshal(opts, &o); err != nil {
		return nil, nil, err
	}
	rpID := a.RPID
	if rpID == "" {
		rpID = o.PublicKey.RP.ID
	}
	user, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("user id: %w", err)
	}
	for _, ex := range o.PublicKey.ExcludeCredentials {
		for _, c := range a.Credentials {
			if b64.EncodeToString(c.ID) == ex.ID {
				return nil, nil, errors.New("InvalidStateError: the authenticator already holds a passkey of this account")
			}
		}
	}
	newKey := a.NewKey
	if newKey == nil {
		newKey = func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }
	}
	key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	public := a.PublicKey
	if public == nil {
		if public, err = COSEKey(key.Public()); err != nil {
			return nil, nil, err
		}
	}
	format, statement := a.Format, a.Statement
	if format == "" {
		format, statement = "none", cborMap()
	}
	const idLen = 32
	id := make([]byte, idLen)
	_, _ = rand.Read(id)
	c := &Credential{ID: id, Key: key, UserHandle: user, RPID: rpID}
	if a.Counting {
		c.Counter = 1
	}
	rpHash := sha256.Sum256([]byte(rpID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, a.flags()|0x40) // attested credential data
	auth = binary.BigEndian.AppendUint32(auth, c.Counter)
	auth = append(auth, make([]byte, 16)...) // AAGUID
	auth = binary.BigEndian.AppendUint16(auth, idLen)
	auth = append(auth, id...)
	auth = append(auth, public...)
	att := cborMap(
		cborText("fmt"), cborText(format),
		cborText("attStmt"), statement,
		cborText("authData"), cborBytes(auth),
	)
	cd := a.clientData("webauthn.create", o.PublicKey.Challenge)
	out, err := json.Marshal(map[string]any{
		"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att),
			"transports": []string{"internal", "hybrid"},
		},
		"clientExtensionResults": map[string]any{"credProps": map[string]any{"rk": true}},
	})
	if err != nil {
		return nil, nil, err
	}
	a.Credentials = append(a.Credentials, c)
	return out, c, nil
}

// Get answers the options of a sign-in or confirmation with the passkey
// c, or, when c is nil, with the first one the options allow (any of the
// site's for a sign-in that names no account).
func (a *Authenticator) Get(opts []byte, c *Credential) ([]byte, error) {
	var o options
	if err := json.Unmarshal(opts, &o); err != nil {
		return nil, err
	}
	rpID := a.RPID
	if rpID == "" {
		rpID = o.PublicKey.RPID
	}
	if c == nil {
		for _, k := range a.Credentials {
			if k.RPID != rpID {
				continue
			}
			allowed := len(o.PublicKey.AllowCredentials) == 0
			for _, ac := range o.PublicKey.AllowCredentials {
				allowed = allowed || ac.ID == b64.EncodeToString(k.ID)
			}
			if allowed {
				c = k
				break
			}
		}
	}
	if c == nil {
		return nil, errors.New("NotAllowedError: no passkey for these options")
	}
	if a.Counting {
		c.Counter++
	}
	return a.Assert(c, o.PublicKey.Challenge, rpID)
}

// Assert signs challenge with c for rpID, with its counter as it is.
func (a *Authenticator) Assert(c *Credential, challenge, rpID string) ([]byte, error) {
	rpHash := sha256.Sum256([]byte(rpID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, a.flags())
	auth = binary.BigEndian.AppendUint32(auth, c.Counter)
	cd := a.clientData("webauthn.get", challenge)
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, auth...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	toSign, opt := digest[:], crypto.SignerOpts(crypto.SHA256)
	if _, ok := c.Key.(ed25519.PrivateKey); ok { // signs the message itself
		toSign, opt = signed, crypto.Hash(0)
	}
	sig, err := c.Key.Sign(rand.Reader, toSign, opt)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(c.ID), "rawId": b64.EncodeToString(c.ID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(auth),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(c.UserHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
}

// Challenge returns the challenge of a ceremony's options.
func Challenge(opts []byte) string {
	var o options
	_ = json.Unmarshal(opts, &o)
	return o.PublicKey.Challenge
}

// ---- the little CBOR the attestation needs ----

func cborHead(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n <= 0xff:
		return []byte{m | 24, byte(n)}
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(n))
	default:
		return binary.BigEndian.AppendUint64([]byte{m | 27}, n)
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }

func cborMap(kv ...[]byte) []byte {
	out := cborHead(5, uint64(len(kv)/2))
	for _, b := range kv {
		out = append(out, b...)
	}
	return out
}

// COSEKey encodes the public key k: ECDSA P-256 (ES256), Ed25519 (EdDSA) or
// RSA (RS256).
func COSEKey(k crypto.PublicKey) ([]byte, error) {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		b, err := k.ECDH()
		if err != nil {
			return nil, err
		}
		raw := b.Bytes() // 0x04 || x || y
		if len(raw) != 65 {
			return nil, errors.New("not a P-256 key")
		}
		return cborMap(
			cborInt(1), cborInt(2), // kty: EC2
			cborInt(3), cborInt(-7), // alg: ES256
			cborInt(-1), cborInt(1), // crv: P-256
			cborInt(-2), cborBytes(raw[1:33]),
			cborInt(-3), cborBytes(raw[33:65]),
		), nil
	case ed25519.PublicKey:
		return cborMap(
			cborInt(1), cborInt(1), // kty: OKP
			cborInt(3), cborInt(-8), // alg: EdDSA
			cborInt(-1), cborInt(6), // crv: Ed25519
			cborInt(-2), cborBytes(k),
		), nil
	case *rsa.PublicKey:
		return RSAKey(k.N.Bytes(), big.NewInt(int64(k.E)).Bytes()), nil
	}
	return nil, fmt.Errorf("a %T is not supported", k)
}

// RSAKey encodes an RSA public key for RS256 with any modulus and exponent.
func RSAKey(modulus, exponent []byte) []byte {
	return cborMap(
		cborInt(1), cborInt(3), // kty: RSA
		cborInt(3), cborInt(-257), // alg: RS256
		cborInt(-1), cborBytes(modulus),
		cborInt(-2), cborBytes(exponent),
	)
}

// Certificates encodes an attestation statement for the format packed, with
// the signature sig and the certificates certs.
func Certificates(sig []byte, certs ...[]byte) []byte {
	list := cborHead(4, uint64(len(certs)))
	for _, c := range certs {
		list = append(list, cborBytes(c)...)
	}
	return cborMap(cborText("alg"), cborInt(-257), cborText("sig"), cborBytes(sig), cborText("x5c"), list)
}
