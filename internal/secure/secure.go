// Package secure provides the cryptographic primitives used across
// wireguard-simpleUI: authenticated encryption of secrets at rest, random
// tokens and identifiers, and token hashing.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const (
	// MasterKeySize is the size in bytes of the master secret.
	MasterKeySize = 32
	sealPrefix    = "v1:"
)

// ErrDecrypt is returned when a sealed value cannot be opened, either because
// it was tampered with, bound to different associated data, or encrypted with
// another key.
var ErrDecrypt = errors.New("secure: unable to decrypt value")

// Box performs authenticated encryption (AES-256-GCM) and MAC operations with
// keys derived from a single master secret via HKDF-SHA256.
type Box struct {
	aead   cipher.AEAD
	macKey []byte
}

// NewBox derives sub-keys from master and returns a ready to use Box.
func NewBox(master []byte) (*Box, error) {
	if len(master) < MasterKeySize {
		return nil, fmt.Errorf("secure: master key must be at least %d bytes", MasterKeySize)
	}
	encKey := derive(master, "wgsui/v1/encryption")
	macKey := derive(master, "wgsui/v1/mac")
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead, macKey: macKey}, nil
}

func derive(master []byte, info string) []byte {
	r := hkdf.New(sha256.New, master, nil, []byte(info))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err) // hkdf can only fail when asked for too much output
	}
	return out
}

// Seal encrypts plaintext. aad binds the ciphertext to a context (for example
// "client:<id>:private_key") so values cannot be swapped between records.
// An empty plaintext yields an empty string.
func (b *Box) Seal(plaintext []byte, aad string) (string, error) {
	if len(plaintext) == 0 {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nil, nonce, plaintext, []byte(aad))
	return sealPrefix + base64.RawStdEncoding.EncodeToString(append(nonce, ct...)), nil
}

// SealString is a convenience wrapper around Seal.
func (b *Box) SealString(plaintext, aad string) (string, error) {
	return b.Seal([]byte(plaintext), aad)
}

// Open decrypts a value produced by Seal with the same aad.
func (b *Box) Open(sealed, aad string) ([]byte, error) {
	if sealed == "" {
		return nil, nil
	}
	if !strings.HasPrefix(sealed, sealPrefix) {
		return nil, ErrDecrypt
	}
	raw, err := base64.RawStdEncoding.DecodeString(sealed[len(sealPrefix):])
	if err != nil || len(raw) < b.aead.NonceSize()+b.aead.Overhead() {
		return nil, ErrDecrypt
	}
	ns := b.aead.NonceSize()
	pt, err := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// OpenString is a convenience wrapper around Open.
func (b *Box) OpenString(sealed, aad string) (string, error) {
	pt, err := b.Open(sealed, aad)
	return string(pt), err
}

// MAC returns HMAC-SHA256 over the concatenation of parts (length-prefixed to
// avoid ambiguity).
func (b *Box) MAC(parts ...string) []byte {
	m := hmac.New(sha256.New, b.macKey)
	for _, p := range parts {
		fmt.Fprintf(m, "%d:", len(p))
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}

// RandomBytes returns n cryptographically secure random bytes.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("secure: crypto/rand failure: " + err.Error())
	}
	return b
}

// RandomToken returns a URL-safe random token with n bytes of entropy.
func RandomToken(n int) string {
	return base64.RawURLEncoding.EncodeToString(RandomBytes(n))
}

// RandomID returns a 128-bit random identifier encoded as hex.
func RandomID() string {
	return hex.EncodeToString(RandomBytes(16))
}

// HashToken returns the hex SHA-256 digest of a high-entropy token. It is
// suitable for storing session identifiers and one-time tokens; it must not be
// used for passwords.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Equal compares two strings in constant time.
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// LoadOrCreateMasterKey returns the master key. If envValue is set it must be a
// base64 encoded key of at least 32 bytes. Otherwise the key is read from
// path, and generated (mode 0600) when the file does not yet exist.
func LoadOrCreateMasterKey(path, envValue string) ([]byte, error) {
	if envValue != "" {
		return decodeKey(envValue)
	}
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) == 0 {
			return nil, fmt.Errorf("secure: the secret key file %s is empty: put the key back from a backup, or remove the file if this server has no data yet", path)
		}
		key, err := decodeKey(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("%w (%s)", err, path)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := RandomBytes(MasterKeySize)
	enc := base64.StdEncoding.EncodeToString(key)
	if err := WriteNew(path, func(w io.Writer) error { _, err := io.WriteString(w, enc+"\n"); return err }); err != nil {
		return nil, err
	}
	return key, nil
}

// WriteNew writes the file path, which must not exist yet, for the owner
// alone: all of it or none, also when the disk is full or the process is
// killed meanwhile, which can leave a file named UnfinishedName.
func WriteNew(path string, write func(io.Writer) error) error {
	if _, err := os.Lstat(path); err == nil { // before the work, and again below
		return &os.PathError{Op: "create", Path: path, Err: os.ErrExist}
	}
	f, err := os.CreateTemp(filepath.Dir(path), UnfinishedName(filepath.Base(path))) // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	// Not Rename at once, which replaces a file that is there by now; some
	// file systems have no links.
	if err := os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		return err
	} else if err != nil {
		if _, serr := os.Lstat(path); !errors.Is(serr, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(f.Name(), path); err != nil {
			return err
		}
	}
	os.Remove(f.Name()) // before the names are on the disk: it can be a key
	// The file is complete and has its name. That some file systems cannot do
	// this, such as network shares, is no reason to say that it failed.
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// RemoveUnfinished removes what a process that was killed in WriteNew left
// beside path. No other may be in it meanwhile.
func RemoveUnfinished(path string) error {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	prefix := strings.TrimSuffix(UnfinishedName(filepath.Base(path)), "*")
	for _, e := range entries {
		n, ok := strings.CutPrefix(e.Name(), prefix)
		if !ok || n == "" || strings.Trim(n, "0123456789") != "" || !e.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(filepath.Dir(path), e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// CommandEnv returns the environment for a command that this program runs:
// its own without its settings, some of which are secrets. A userspace
// implementation of WireGuard keeps running with it.
func CommandEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(strings.ToUpper(v), "WGSUI_") })
}

// UnfinishedName is the pattern of the names that WriteNew gives to the file
// base until it is complete.
func UnfinishedName(base string) string { return "." + base + "-*" }

func decodeKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil {
			if len(k) < MasterKeySize {
				return nil, fmt.Errorf("secure: secret key must decode to at least %d bytes", MasterKeySize)
			}
			return k, nil
		}
	}
	return nil, errors.New("secure: secret key is not valid base64")
}

// RestrictPermissions makes sure path (a file or directory holding secrets)
// is not accessible to group or others. With fix it removes those bits and
// reports changed; otherwise it only reports whether they are set. A missing
// path is not an error.
func RestrictPermissions(path string, fix bool) (loose bool, err error) {
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	mode := fi.Mode().Perm()
	if mode&0o077 == 0 {
		return false, nil
	}
	if fix {
		return true, os.Chmod(path, mode&^0o077)
	}
	return true, nil
}
