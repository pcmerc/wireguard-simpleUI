package backup

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const pass = "correct horse battery"

// Cheap key derivation keeps the tests fast; TestRealParameters checks the
// real ones.
func init() { newParams = params{1, 64, 1} }

func sample() *Contents {
	return &Contents{
		Format:     Format,
		CreatedAt:  time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		AppVersion: "0.6.0",
		MasterKey:  bytes.Repeat([]byte{7}, 32),
		Dump: store.Dump{SchemaVersion: 3, Tables: map[string][]map[string]any{
			"app_users":  {{"id": "u1", "username": "alice", "disabled": false, "locked_until": int64(-1), "created_at": int64(9223372036854775807)}},
			"audit_log":  {},
			"app_groups": {{"name": "Ünïcødé ✓\n\"quoted\""}},
		}},
	}
}

func encrypt(t *testing.T, c *Contents) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Encrypt(&buf, c, pass); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRoundTrip(t *testing.T) {
	in := sample()
	data := encrypt(t, in)
	if !bytes.HasPrefix(data, []byte(magic)) {
		t.Fatal("missing magic")
	}
	for _, secret := range [][]byte{in.MasterKey, []byte("alice"), []byte("app_users")} {
		if bytes.Contains(data, secret) {
			t.Fatalf("file contains %q in the clear", secret)
		}
	}
	out, err := Decrypt(bytes.NewReader(data), pass)
	if err != nil {
		t.Fatal(err)
	}
	if asJSON(t, out) != asJSON(t, in) {
		t.Fatalf("got %s\nwant %s", asJSON(t, out), asJSON(t, in))
	}
	// Numbers stay exact, as store.Import needs.
	if n, ok := out.Tables["app_users"][0]["created_at"].(json.Number); !ok || n.String() != "9223372036854775807" {
		t.Fatalf("created_at: %#v", out.Tables["app_users"][0]["created_at"])
	}
	// Two backups of the same data differ (fresh salt and nonce).
	if bytes.Equal(data, encrypt(t, in)) {
		t.Fatal("encryption is deterministic")
	}
}

func TestRealParameters(t *testing.T) {
	saved := newParams
	newParams = params{argonTime, argonMemory, argonThreads}
	defer func() { newParams = saved }()
	data := encrypt(t, sample())
	if got := binary.BigEndian.Uint32(data[8:12]); got != argonTime {
		t.Fatalf("time %d", got)
	}
	if got := binary.BigEndian.Uint32(data[12:16]); got != argonMemory {
		t.Fatalf("memory %d", got)
	}
	if _, err := Decrypt(bytes.NewReader(data), pass); err != nil {
		t.Fatal(err)
	}
}

func TestWrongPassphrase(t *testing.T) {
	data := encrypt(t, sample())
	for _, p := range []string{"", "correct horse battery ", "Correct horse battery", pass[:len(pass)-1]} {
		if _, err := Decrypt(bytes.NewReader(data), p); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%q: %v", p, err)
		}
	}
}

// Changing any byte, the header included, or cutting the file is detected.
func TestTampering(t *testing.T) {
	data := encrypt(t, sample())
	for i := range data {
		bad := slices.Clone(data)
		bad[i] ^= 0x01
		_, err := Decrypt(bytes.NewReader(bad), pass)
		if err == nil {
			t.Fatalf("byte %d: change not detected", i)
		}
		if i < len(magic) && !errors.Is(err, ErrNotBackup) {
			t.Errorf("byte %d: %v", i, err)
		}
	}
	for _, n := range []int{0, 1, len(magic), headerLen - 1, headerLen, headerLen + 15, len(data) - 1} {
		if _, err := Decrypt(bytes.NewReader(data[:n]), pass); err == nil {
			t.Errorf("cut at %d: accepted", n)
		}
	}
	if _, err := Decrypt(bytes.NewReader(append(slices.Clone(data), 0)), pass); !errors.Is(err, ErrDecrypt) {
		t.Errorf("appended byte: %v", err)
	}
}

// Key derivation parameters come from the file, so they are bounded before
// any work is done.
func TestHeaderLimits(t *testing.T) {
	data := encrypt(t, sample())
	set := func(time, memory uint32, threads uint8) []byte {
		bad := slices.Clone(data)
		binary.BigEndian.PutUint32(bad[8:12], time)
		binary.BigEndian.PutUint32(bad[12:16], memory)
		bad[16] = threads
		return bad
	}
	for _, tc := range []struct {
		time, memory uint32
		threads      uint8
	}{
		{0, 64, 1},
		{maxArgonTime + 1, 64, 1},
		{0xffffffff, 64, 1},
		{1, maxArgonMemory + 1, 1},
		{1, 0xffffffff, 1},
		{1, 64, 0},
		{1, 64, maxArgonThreads + 1},
		{1, 7, 1},
	} {
		start := time.Now()
		_, err := Decrypt(bytes.NewReader(set(tc.time, tc.memory, tc.threads)), pass)
		if !errors.Is(err, ErrNotBackup) {
			t.Errorf("%+v: %v", tc, err)
		}
		if time.Since(start) > time.Second {
			t.Errorf("%+v: rejected only after %v", tc, time.Since(start))
		}
	}
}

func TestNotABackup(t *testing.T) {
	for _, in := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte("WGSUIBK0"), 20), []byte(`{"format":1}`)} {
		if _, err := Decrypt(bytes.NewReader(in), pass); !errors.Is(err, ErrNotBackup) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestSizeLimits(t *testing.T) {
	data := encrypt(t, sample())
	saved := fileLimit
	fileLimit = int64(len(data) - 1)
	_, err := Decrypt(bytes.NewReader(data), pass)
	fileLimit = saved
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("file limit: %v", err)
	}

	// A small file that expands beyond the limit is refused.
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write([]byte(`{"format":1,"app_version":"` + strings.Repeat("a", 1<<20) + `"}`))
	zw.Close()
	var file bytes.Buffer
	if err := seal(&file, zipped.Bytes(), pass); err != nil {
		t.Fatal(err)
	}
	savedPlain := plainLimit
	plainLimit = 1 << 19
	_, err = Decrypt(bytes.NewReader(file.Bytes()), pass)
	plainLimit = savedPlain
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("plain limit: %v", err)
	}
}

// Contents are checked after decryption.
func TestContentsChecks(t *testing.T) {
	sealJSON := func(raw string, compress bool) []byte {
		var plain bytes.Buffer
		if compress {
			zw := gzip.NewWriter(&plain)
			zw.Write([]byte(raw))
			zw.Close()
		} else {
			plain.WriteString(raw)
		}
		var file bytes.Buffer
		if err := seal(&file, plain.Bytes(), pass); err != nil {
			t.Fatal(err)
		}
		return file.Bytes()
	}
	key := `"master_key":"` + strings.Repeat("A", 43) + `="`
	ok := `{"format":1,` + key + `,"schema_version":3,"tables":{}}`
	if _, err := Decrypt(bytes.NewReader(sealJSON(ok, true)), pass); err != nil {
		t.Fatalf("valid contents: %v", err)
	}
	for name, tc := range map[string]struct {
		raw      string
		compress bool
		is       error
	}{
		"not gzip":       {ok, false, ErrDecrypt},
		"newer format":   {`{"format":2,"new_field":true}`, true, ErrNewer},
		"no format":      {`{` + key + `,"schema_version":3,"tables":{}}`, true, nil},
		"unknown field":  {`{"format":1,"extra":1,` + key + `,"schema_version":3,"tables":{}}`, true, nil},
		"trailing data":  {ok + `{}`, true, nil},
		"not json":       {`format=1`, true, nil},
		"short key":      {`{"format":1,"master_key":"AAAA","schema_version":3,"tables":{}}`, true, nil},
		"no key":         {`{"format":1,"schema_version":3,"tables":{}}`, true, nil},
		"no tables":      {`{"format":1,` + key + `,"schema_version":3}`, true, nil},
		"tables not map": {`{"format":1,` + key + `,"schema_version":3,"tables":[]}`, true, nil},
	} {
		_, err := Decrypt(bytes.NewReader(sealJSON(tc.raw, tc.compress)), pass)
		if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPassphraseRules(t *testing.T) {
	for p, ok := range map[string]bool{
		strings.Repeat("a", MinPassphrase-1): false,
		strings.Repeat("a", MinPassphrase):   true,
		strings.Repeat("ü", MinPassphrase):   true, // counted in characters
		strings.Repeat("ü", MaxPassphrase):   true,
		strings.Repeat("a", MaxPassphrase+1): false,
		"valid-length\xff\xfe":               false,
	} {
		if err := CheckPassphrase(p); (err == nil) != ok {
			t.Errorf("%q: %v", p, err)
		}
		var buf bytes.Buffer
		if err := Encrypt(&buf, sample(), p); (err == nil) != ok {
			t.Errorf("encrypt with %q: %v", p, err)
		}
	}
	if err := Encrypt(&bytes.Buffer{}, &Contents{MasterKey: make([]byte, 16), Dump: store.Dump{Tables: map[string][]map[string]any{}}}, pass); err == nil {
		t.Error("short master key accepted")
	}
}

func TestReadPassphraseFile(t *testing.T) {
	dir := t.TempDir()
	for content, want := range map[string]string{
		"secret phrase 1\n":         "secret phrase 1",
		"secret phrase 1\r\n":       "secret phrase 1",
		"  spaced  \n":              "  spaced  ",
		"first line\nsecond line\n": "first line",
		"no newline":                "no newline",
		strings.Repeat("x", 10000):  strings.Repeat("x", 4*MaxPassphrase+2),
		"\n":                        "",
	} {
		p := filepath.Join(dir, "pass")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadPassphraseFile(p)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", content, got, err)
		}
	}
	if _, err := ReadPassphraseFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName(time.Now()))
	if err := WriteFile(path, sample(), pass); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if _, err := ReadFile(path, pass); err != nil {
		t.Fatal(err)
	}
	// An existing file is never overwritten, nor removed on failure.
	if err := WriteFile(path, sample(), pass); err == nil {
		t.Fatal("overwrote a file")
	}
	if _, err := ReadFile(path, pass); err != nil {
		t.Fatalf("existing backup damaged: %v", err)
	}
	// A failed write leaves nothing behind.
	bad := filepath.Join(dir, "bad"+Ext)
	if err := WriteFile(bad, sample(), "short"); err == nil {
		t.Fatal("short passphrase accepted")
	}
	if _, err := os.Stat(bad); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed write left a file: %v", err)
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	var names []string
	for i := range 10 {
		n := FileName(base.Add(time.Duration(i) * 24 * time.Hour))
		names = append(names, n)
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	others := []string{"notes.txt", "wireguard-simpleui-backup-latest.wgsbk", "wireguard-simpleui-backup-20261201-030000.wgsbk.bak", "manual" + Ext}
	for _, n := range others {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory named like a backup is left alone.
	if err := os.Mkdir(filepath.Join(dir, FileName(base.Add(-time.Hour))), 0o700); err != nil {
		t.Fatal(err)
	}
	removed, err := Prune(dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(removed, []string{names[2], names[1], names[0]}) {
		t.Fatalf("removed %v", removed)
	}
	left, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 7 || left[0].Name() != names[9] {
		t.Fatalf("left %d, newest %s", len(left), left[0].Name())
	}
	for _, n := range others {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s removed: %v", n, err)
		}
	}
}

func TestFileName(t *testing.T) {
	loc := time.FixedZone("x", 5*3600)
	got := FileName(time.Date(2026, 12, 18, 9, 4, 5, 0, loc))
	if got != "wireguard-simpleui-backup-20261218-040405.wgsbk" || !fileRe.MatchString(got) {
		t.Fatal(got)
	}
}
