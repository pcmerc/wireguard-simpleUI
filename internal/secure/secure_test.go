package secure

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func newBox(t *testing.T) *Box {
	t.Helper()
	b, err := NewBox(RandomBytes(MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenRoundTrip(t *testing.T) {
	b := newBox(t)
	ct, err := b.SealString("secret value", "client:1:private_key")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ct, "secret value") {
		t.Fatal("ciphertext contains plaintext")
	}
	pt, err := b.OpenString(ct, "client:1:private_key")
	if err != nil || pt != "secret value" {
		t.Fatalf("open = %q, %v", pt, err)
	}
	ct2, _ := b.SealString("secret value", "client:1:private_key")
	if ct == ct2 {
		t.Fatal("nonce reuse: identical ciphertexts")
	}
}

func TestOpenRejectsWrongAADAndTampering(t *testing.T) {
	b := newBox(t)
	ct, _ := b.SealString("k", "client:1:private_key")
	if _, err := b.OpenString(ct, "client:2:private_key"); err == nil {
		t.Fatal("ciphertext moved to another row must not decrypt")
	}
	raw := []byte(ct)
	raw[len(raw)/2] ^= 1
	if _, err := b.OpenString(string(raw), "client:1:private_key"); err == nil {
		t.Fatal("tampered ciphertext must not decrypt")
	}
	other := newBox(t)
	if _, err := other.OpenString(ct, "client:1:private_key"); err == nil {
		t.Fatal("other key must not decrypt")
	}
	if v, err := b.OpenString("", "x"); err != nil || v != "" {
		t.Fatal("empty input must decode to empty")
	}
	if _, err := b.OpenString("plaintext", "x"); err == nil {
		t.Fatal("unprefixed input must fail")
	}
}

func TestMACDomainSeparation(t *testing.T) {
	b := newBox(t)
	if string(b.MAC("ab", "c")) == string(b.MAC("a", "bc")) {
		t.Fatal("MAC must separate parts")
	}
	if string(b.MAC("x")) != string(b.MAC("x")) {
		t.Fatal("MAC must be deterministic")
	}
}

func TestTokens(t *testing.T) {
	a, c := RandomToken(32), RandomToken(32)
	if a == c || len(a) != 43 {
		t.Fatalf("bad tokens %q %q", a, c)
	}
	if HashToken(a) == a || HashToken(a) != HashToken(a) {
		t.Fatal("HashToken")
	}
	if !Equal("abc", "abc") || Equal("abc", "abd") {
		t.Fatal("Equal")
	}
	if len(RandomID()) != 32 {
		t.Fatal("RandomID length")
	}
}

func TestMasterKeyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "secret.key")
	k1, err := LoadOrCreateMasterKey(p, "")
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, %v", st.Mode(), err)
	}
	k2, err := LoadOrCreateMasterKey(p, "")
	if err != nil || string(k1) != string(k2) {
		t.Fatal("key must be stable across loads")
	}
	if _, err := LoadOrCreateMasterKey(p, "c2hvcnQ="); err == nil {
		t.Fatal("short env key must be rejected")
	}
}

func TestRestrictPermissions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if loose, err := RestrictPermissions(p, false); err != nil || !loose {
		t.Fatalf("loose=%t err=%v", loose, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatal("changed without fix")
	}
	if loose, err := RestrictPermissions(p, true); err != nil || !loose {
		t.Fatalf("fix: loose=%t err=%v", loose, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if loose, _ := RestrictPermissions(p, true); loose {
		t.Fatal("still loose")
	}
	if loose, err := RestrictPermissions(filepath.Join(dir, "missing"), true); loose || err != nil {
		t.Fatal("missing path")
	}
}

func TestCommandEnv(t *testing.T) {
	t.Setenv("WGSUI_SECRET_KEY", "x")
	t.Setenv("WGSUI_BACKUP_PASSPHRASE", "x")
	t.Setenv("SOMETHING", "WGSUI_y")
	env := CommandEnv()
	if !slices.Contains(env, "SOMETHING=WGSUI_y") || !slices.ContainsFunc(env, func(v string) bool { return strings.HasPrefix(v, "PATH=") }) {
		t.Error("missing", env)
	}
	if slices.ContainsFunc(env, func(v string) bool { return strings.HasPrefix(v, "WGSUI_") }) {
		t.Error("has a setting")
	}
}

func TestMasterKeyFileIsWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "secret.key")
	key, err := LoadOrCreateMasterKey(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := LoadOrCreateMasterKey(path, ""); err != nil || string(again) != string(key) {
		t.Errorf("read again: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", fi.Mode(), err)
	}
	if list, _ := os.ReadDir(filepath.Dir(path)); len(list) != 1 {
		t.Errorf("%d files", len(list))
	}
	// One that is there is never replaced.
	if err := WriteNew(path, func(io.Writer) error { return nil }); !os.IsExist(err) {
		t.Errorf("written over: %v", err)
	}
	// Nor is one that came meanwhile, and what fails leaves nothing.
	other := filepath.Join(filepath.Dir(path), "other")
	if err := WriteNew(other, func(io.Writer) error { return os.WriteFile(other, []byte("theirs"), 0o600) }); !os.IsExist(err) {
		t.Errorf("written over: %v", err)
	}
	if b, _ := os.ReadFile(other); string(b) != "theirs" {
		t.Errorf("%q", b)
	}
	if err := WriteNew(path+"2", func(w io.Writer) error { _, _ = w.Write([]byte("a part")); return io.ErrShortWrite }); err != io.ErrShortWrite {
		t.Error(err)
	}
	if list, _ := os.ReadDir(filepath.Dir(path)); len(list) != 2 {
		t.Errorf("%d files", len(list))
	}
	// An error says which file it is about.
	for _, content := range []string{"", "\n", "short"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateMasterKey(path, ""); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%q: %v", content, err)
		}
	}
}

// What a process that was killed left of a key goes, and nothing else.
func TestRemoveUnfinished(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")
	for _, name := range []string{"secret.key", ".secret.key-123", ".secret.key-", ".secret.key-1x", ".secret.key.restoring-7", "secret.key-1", ".secret.keys-1"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := func() string {
		var out []string
		list, _ := os.ReadDir(dir)
		for _, e := range list {
			out = append(out, e.Name())
		}
		return strings.Join(out, " ")
	}
	if err := RemoveUnfinished(path); err != nil || names() != ".secret.key- .secret.key-1x .secret.key.restoring-7 .secret.keys-1 secret.key secret.key-1" {
		t.Errorf("%v: %s", err, names())
	}
	if err := RemoveUnfinished(path + ".restoring"); err != nil || strings.Contains(names(), "-7") {
		t.Errorf("%v: %s", err, names())
	}
}
