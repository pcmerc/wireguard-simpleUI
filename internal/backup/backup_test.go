package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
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

// Contents over the size limit leave out the oldest audit log entries.
func TestSizeLimitTrimsAudit(t *testing.T) {
	saved := plainLimit
	t.Cleanup(func() { plainLimit = saved })
	c := sample()
	for i := range 200 {
		c.Tables["audit_log"] = append(c.Tables["audit_log"], map[string]any{
			"id": fmt.Sprint(i), "at": int64(1000 - i), "details": strings.Repeat("x", 100)})
	}
	full, size, err := compress(t.Context(), c)
	if err != nil || len(full) == 0 {
		t.Fatal(err)
	}
	plainLimit = size - 5000
	var buf bytes.Buffer
	if err := Encrypt(&buf, c, pass); err != nil {
		t.Fatal(err)
	}
	if c.AuditOmitted == 0 || c.AuditOmitted == 200 {
		t.Fatalf("left out %d of 200", c.AuditOmitted)
	}
	got, err := Decrypt(bytes.NewReader(buf.Bytes()), pass)
	if err != nil {
		t.Fatal(err)
	}
	kept := got.Tables["audit_log"]
	if len(kept) != 200-c.AuditOmitted {
		t.Fatalf("kept %d", len(kept))
	}
	// The newest entries (lowest i) are kept.
	for _, r := range kept {
		if at, _ := r["at"].(json.Number).Int64(); at <= int64(1000-200+c.AuditOmitted) {
			t.Fatalf("kept an old entry: %v", r["at"])
		}
	}
	// Too large even without the audit log.
	plainLimit = 10
	if err := Encrypt(&bytes.Buffer{}, sample(), pass); !errors.Is(err, ErrContentsTooLarge) {
		t.Fatalf("too large without the audit log: %v", err)
	}
}

// Rows and values are bounded both when a backup is made and when it is
// read, and so is the nesting of the contents.
func TestShapeLimits(t *testing.T) {
	savedRows, savedValues := rowLimit, valueLimit
	t.Cleanup(func() { rowLimit, valueLimit = savedRows, savedValues })
	rowLimit, valueLimit = 3, 10
	// Over the limits, the oldest audit log entries are left out.
	big := sample()
	big.Tables["audit_log"] = []map[string]any{{"id": "new", "at": int64(30)}, {"id": "old", "at": int64(10)}, {"id": "mid", "at": int64(20)}}
	if err := Encrypt(&bytes.Buffer{}, big, pass); err != nil {
		t.Fatalf("rows over the limit: %v", err)
	}
	if got := asJSON(t, big.Tables["audit_log"]); big.AuditOmitted != 2 || got != `[{"at":30,"id":"new"}]` {
		t.Fatalf("rows over the limit: %d left out, kept %s", big.AuditOmitted, got)
	}
	// Without the audit log, contents over the limits are refused.
	many := sample()
	many.Tables["app_groups"] = append(many.Tables["app_groups"], map[string]any{"name": "b"}, map[string]any{"name": "c"})
	many.Tables["audit_log"] = []map[string]any{{"id": "1"}}
	if err := Encrypt(&bytes.Buffer{}, many, pass); !errors.Is(err, ErrContentsTooLarge) {
		t.Fatalf("rows over the limit without the audit log: %v", err)
	}
	wide := sample()
	wide.Tables["app_users"][0]["a"], wide.Tables["app_users"][0]["b"], wide.Tables["app_users"][0]["c"] = 1, 2, 3
	wide.Tables["app_users"][0]["d"], wide.Tables["app_users"][0]["e"], wide.Tables["app_users"][0]["f"] = 4, 5, 6
	if err := Encrypt(&bytes.Buffer{}, wide, pass); !errors.Is(err, ErrContentsTooLarge) {
		t.Fatalf("values over the limit: %v", err)
	}
	data := encrypt(t, sample())
	if _, err := Decrypt(bytes.NewReader(data), pass); err != nil {
		t.Fatalf("within the limits: %v", err)
	}

	sealRaw := func(raw string) []byte {
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		zw.Write([]byte(raw))
		zw.Close()
		var file bytes.Buffer
		if err := seal(&file, zipped.Bytes(), pass); err != nil {
			t.Fatal(err)
		}
		return file.Bytes()
	}
	key := `"master_key":"` + strings.Repeat("A", 43) + `="`
	rows := strings.Repeat(`{"id":"x"},`, 5)
	cells := `{` + strings.Repeat(`"a":1,`, 100) + `"b":2}`
	for name, raw := range map[string]string{
		"rows":   `{"format":1,` + key + `,"schema_version":3,"tables":{"audit_log":[` + rows + `{}]}}`,
		"values": `{"format":1,` + key + `,"schema_version":3,"tables":{"audit_log":[` + cells + `]}}`,
		"nested": `{"format":1,` + key + `,"schema_version":3,"tables":{"audit_log":[{"id":[[1]]}]}}`,
		"empty":  `{"format":1,` + key + `,"schema_version":3,"tables":{"audit_log":[{},{},{},{},{}]}}`,
	} {
		if _, err := Decrypt(bytes.NewReader(sealRaw(raw)), pass); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Brackets and quotes inside strings do not count.
	rowLimit, valueLimit = 3, 3
	str := `{"format":1,` + key + `,"schema_version":3,"tables":{"audit_log":[{"id":"{[{[\"::::\\}]"}]}}`
	if _, err := Decrypt(bytes.NewReader(sealRaw(str)), pass); err != nil {
		t.Fatalf("brackets in a string: %v", err)
	}
}

// A version that could not come from a release is not shown as it is.
func TestVersionChecked(t *testing.T) {
	for v, want := range map[string]string{
		"0.7.1": "0.7.1", "0.7.0-e2e": "0.7.0-e2e", "dev": "dev",
		"\x1b[2J0.7.1": "unknown", "0.7.1 (patched)": "unknown", "": "unknown", strings.Repeat("1", 65): "unknown",
	} {
		c := sample()
		c.AppVersion = v
		got, err := Decrypt(bytes.NewReader(encrypt(t, c)), pass)
		if err != nil || got.AppVersion != want {
			t.Errorf("%q: %q %v", v, got.AppVersion, err)
		}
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

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName(time.Now()))
	if err := WriteFile(context.Background(), path, sample(), pass); err != nil {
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
	if err := WriteFile(context.Background(), path, sample(), pass); err == nil {
		t.Fatal("overwrote a file")
	}
	if _, err := ReadFile(path, pass); err != nil {
		t.Fatalf("existing backup damaged: %v", err)
	}
	// A failed write leaves nothing behind.
	bad := filepath.Join(dir, "bad"+Ext)
	if err := WriteFile(context.Background(), bad, sample(), "short"); err == nil {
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
		if err := os.WriteFile(filepath.Join(dir, n), []byte(magic), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	others := []string{"notes.txt", "wireguard-simpleui-backup-latest.wgsbk", "wireguard-simpleui-backup-20261201-030000.wgsbk.bak", "manual" + Ext}
	for _, n := range others {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(magic), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory named like a backup is left alone.
	if err := os.Mkdir(filepath.Join(dir, FileName(base.Add(-time.Hour))), 0o700); err != nil {
		t.Fatal(err)
	}
	// So are backups dated in the future: they neither count nor go.
	now := base.Add(9 * 24 * time.Hour)
	future := []string{FileName(now.Add(FutureSlack + time.Minute)), FileName(now.AddDate(1, 0, 0)), "wireguard-simpleui-backup-20371231-235959.wgsbk"}
	// Written while the clock was ahead: last written then, too.
	for _, n := range future {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(magic), 0o600); err != nil {
			t.Fatal(err)
		}
		at, _ := FileTime(n)
		if err := os.Chtimes(filepath.Join(dir, n), at, at); err != nil {
			t.Fatal(err)
		}
	}
	others = append(others, future...)
	soon := FileName(now.Add(FutureSlack))
	if err := os.WriteFile(filepath.Join(dir, soon), []byte(magic), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, soon), now.Add(FutureSlack), now.Add(FutureSlack)); err != nil {
		t.Fatal(err)
	}
	removed, err := Prune(dir, 8, now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(removed, []string{names[2], names[1], names[0]}) {
		t.Fatalf("removed %v", removed)
	}
	left, err := List(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 8 || left[0].Name() != soon || left[1].Name() != names[9] {
		t.Fatalf("left %d, newest %s", len(left), left[0].Name())
	}
	if got, _ := Future(dir, now); len(got) != 3 {
		t.Fatalf("future: %v", got)
	}
	for _, n := range others {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s removed: %v", n, err)
		}
	}
}

func TestFileName(t *testing.T) {
	loc := time.FixedZone("x", 5*3600)
	at := time.Date(2026, 12, 18, 9, 4, 5, 0, loc)
	got := FileName(at)
	if !regexp.MustCompile(`^wireguard-simpleui-backup-20261218-040405-[0-9a-f]{8}\.wgsbk$`).MatchString(got) || !fileRe.MatchString(got) {
		t.Fatal(got)
	}
	if FileName(at) == got {
		t.Fatal("the same name twice")
	}
	// Backups made before 0.7.3 have no random part.
	for _, name := range []string{got, "wireguard-simpleui-backup-20261218-040405.wgsbk"} {
		if ts, ok := FileTime(name); !ok || !ts.Equal(time.Date(2026, 12, 18, 4, 4, 5, 0, time.UTC)) {
			t.Fatalf("FileTime(%s): %v %v", name, ts, ok)
		}
	}
	for _, bad := range []string{"wireguard-simpleui-backup-20261318-040405.wgsbk", "x" + got, got + ".tmp"} {
		if _, ok := FileTime(bad); ok {
			t.Errorf("FileTime(%q) ok", bad)
		}
	}
}

// Arrays of anything count against the row limit: decoding allocates for
// each element, of the right type or not.
func TestShapeCountsArrayElements(t *testing.T) {
	saved := rowLimit
	t.Cleanup(func() { rowLimit = saved })
	rowLimit = 100
	scalars := `{"tables":{"audit_log":[` + strings.Repeat("0,", 200) + `0]}}`
	if err := checkShape([]byte(scalars)); !errors.Is(err, ErrContentsTooLarge) {
		t.Fatalf("scalar elements: %v", err)
	}
	arrays := `{"tables":{"audit_log":[` + strings.Repeat("[],", 200) + `[]]}}`
	if err := checkShape([]byte(arrays)); !errors.Is(err, ErrContentsTooLarge) {
		t.Fatalf("empty array elements: %v", err)
	}
	// Within the limit, and commas in objects and strings do not count.
	ok := `{"tables":{"a":[ ],"b":[{"x":1,"y":"a,b,[c]"}],"c":[` + strings.Repeat(`{"z":2},`, 90) + `{}]}}`
	if err := checkShape([]byte(ok)); err != nil {
		t.Fatalf("within the limits: %v", err)
	}
	if err := checkShape([]byte(`]]`)); err == nil {
		t.Fatal("unbalanced brackets accepted")
	}
}

// Files that others could have put in a shared directory are not backups:
// readable or writable by others, or of another user.
func TestListOwnFilesOnly(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	mine := FileName(now.Add(-48 * time.Hour))
	if err := os.WriteFile(filepath.Join(dir, mine), []byte(magic), 0o600); err != nil {
		t.Fatal(err)
	}
	loose := FileName(now.Add(-time.Hour))
	if err := os.WriteFile(filepath.Join(dir, loose), []byte(magic), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, loose), 0o664); err != nil {
		t.Fatal(err)
	}
	// What a version before 0.14.4 left when it was killed meanwhile.
	empty := FileName(now.Add(-30 * time.Minute))
	if err := os.WriteFile(filepath.Join(dir, empty), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	planted := []string{loose, empty}
	if os.Geteuid() == 0 {
		other := FileName(now.Add(-2 * time.Hour))
		if err := os.WriteFile(filepath.Join(dir, other), []byte(magic), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(filepath.Join(dir, other), 65534, 65534); err != nil {
			t.Fatal(err)
		}
		planted = append(planted, other)
	}
	files, err := List(dir, now)
	if err != nil || len(files) != 1 || files[0].Name() != mine {
		t.Fatalf("list: %v %v", files, err)
	}
	// Keeping none removes the real backup only.
	removed, err := Prune(dir, 0, now)
	if err != nil || len(removed) != 1 || removed[0] != mine {
		t.Fatalf("prune: %v %v", removed, err)
	}
	for _, n := range planted {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

// A process that is killed while it writes a backup leaves nothing that
// counts as one, and it is removed later.
func TestRemoveUnfinished(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	name := FileName(now)
	err := secure.WriteNew(filepath.Join(dir, name), func(w io.Writer) error {
		if _, err := io.WriteString(w, magic); err != nil {
			return err
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || !unfinishedRe.MatchString(entries[0].Name()) {
			t.Fatalf("%v, %v", entries, err)
		}
		if files, err := List(dir, now); err != nil || len(files) > 0 {
			t.Errorf("counts already: %v, %v", files, err)
		}
		// As if killed: a second name of it stays.
		return os.Link(filepath.Join(dir, entries[0].Name()), filepath.Join(dir, "."+name+"-1"))
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{".wireguard-simpleui-notes", "." + name, "." + name + "-x", name + "-1"} {
		if err := os.WriteFile(filepath.Join(dir, other), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int { e, _ := os.ReadDir(dir); return len(e) }
	// A second name of a whole file is not one that was interrupted.
	if at, ok := Interrupted(dir, now); ok {
		t.Error(at)
	}
	left := filepath.Join(dir, "."+name+"-2")
	for file, mode := range map[string]os.FileMode{left: 0o600, left + "3": 0o644, filepath.Join(dir, ".wireguard-simpleui-before-restore-x.wgsbk-4"): 0o600} {
		if err := errors.Join(os.WriteFile(file, nil, mode), os.Chmod(file, mode)); err != nil {
			t.Fatal(err)
		}
		if at, ok := Interrupted(dir, now); ok != (file == left) || ok && now.Sub(at).Abs() > time.Minute {
			t.Errorf("%s: %v %v", file, at, ok)
		}
		if _, ok := Interrupted(dir, now.Add(61*time.Minute)); ok {
			t.Errorf("%s: an hour later", file)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveUnfinished(dir, now.Add(50*time.Minute)); err != nil || count() != 6 {
		t.Errorf("%d, %v", count(), err)
	}
	if err := RemoveUnfinished(dir, now.Add(61*time.Minute)); err != nil || count() != 5 {
		t.Errorf("%d, %v", count(), err)
	}
	if files, err := List(dir, now); err != nil || len(files) != 1 || files[0].Name() != name {
		t.Errorf("%v, %v", files, err)
	}
}

// writeAt writes a file that begins like a backup, named and last
// written at t.
func writeAt(t *testing.T, dir string, at time.Time) string {
	t.Helper()
	name := FileName(at)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(magic+"rest of a backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, at, at.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	return name
}

// A backup with a further hard link, made elsewhere, still counts and is
// pruned. A link to another file of this user does not count and is never
// removed, and a link to an older backup under a newer name does not count
// but goes when that backup is pruned. A backup with several names counts
// once, by the newest that is not after it was written, so a link under
// an older date does not have it pruned early, and all its names are
// pruned with it.
func TestListLinkedFiles(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	link := func(from, to string) {
		t.Helper()
		if err := os.Link(from, to); err != nil {
			t.Fatal(err)
		}
	}
	old := writeAt(t, dir, now.Add(-72*time.Hour))
	linked := writeAt(t, dir, now.Add(-48*time.Hour))
	link(filepath.Join(dir, linked), filepath.Join(elsewhere, "copy"))
	twice := writeAt(t, dir, now.Add(-24*time.Hour))
	second := FileName(now.Add(-24*time.Hour + time.Minute))
	link(filepath.Join(dir, twice), filepath.Join(dir, second))
	backdated := FileName(now.Add(-96 * time.Hour)) // the newest backup, as an old one
	link(filepath.Join(dir, twice), filepath.Join(dir, backdated))

	victim := filepath.Join(elsewhere, "secret.key")
	if err := os.WriteFile(victim, []byte("key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(victim, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	planted := FileName(now.Add(-time.Hour))
	link(victim, filepath.Join(dir, planted))
	renamed := FileName(now.Add(-30 * time.Minute)) // the oldest backup, as a new one
	link(filepath.Join(dir, old), filepath.Join(dir, renamed))

	files, err := List(dir, now)
	var names []string
	for _, fi := range files {
		names = append(names, fi.Name())
	}
	if err != nil || !slices.Equal(names, []string{second, linked, old}) {
		t.Fatalf("list: %v %v", names, err)
	}
	ignored, _ := Ignored(dir)
	slices.Sort(ignored)
	want := []string{planted, renamed}
	slices.Sort(want)
	if !slices.Equal(ignored, want) {
		t.Fatalf("ignored: %v", ignored)
	}
	removed, err := Prune(dir, 1, now)
	slices.Sort(removed)
	want = []string{linked, old, renamed}
	slices.Sort(want)
	if err != nil || !slices.Equal(removed, want) {
		t.Fatalf("prune: %v %v", removed, err)
	}
	if _, err := Prune(dir, 0, now); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(dir)
	var leftNames []string
	for _, e := range left {
		leftNames = append(leftNames, e.Name())
	}
	slices.Sort(leftNames)
	want = []string{planted}
	if !slices.Equal(leftNames, want) {
		t.Fatalf("left: %v", leftNames)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal(err)
	}
}

// On a share that shows every file as one that others can read, no backup is
// removed, and that is said.
func TestReadableByOthers(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	var names []string
	for i := range 3 {
		names = append(names, writeAt(t, dir, now.Add(time.Duration(i-3)*time.Hour)))
		if err := os.Chmod(filepath.Join(dir, names[i]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(names)
	ignored, err := Ignored(dir)
	if slices.Sort(ignored); err != nil || !slices.Equal(ignored, names) {
		t.Errorf("ignored: %v %v, want %v", ignored, err, names)
	}
	if removed, err := Prune(dir, 1, now); err != nil || len(removed) != 0 {
		t.Errorf("removed: %v %v", removed, err)
	}
}

// Backups on a share that shows every file as another user's are named.
func TestOtherOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	name := FileName(time.Now())
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if l, err := Ignored(dir); err != nil || len(l) != 1 || l[0] != name {
		t.Errorf("%v, %v", l, err)
	}
}

// A backup ends early when nobody waits for it any more, whatever it does.
func TestEncryptUntil(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var buf bytes.Buffer
	half := writerFunc(func(p []byte) (int, error) {
		if buf.Len() > 3<<20 {
			cancel()
		}
		return buf.Write(p)
	})
	if n, err := (untilDone{ctx, half}).Write(make([]byte, 20<<20)); !errors.Is(err, context.Canceled) || n != buf.Len() || n > 6<<20 {
		t.Errorf("%d of %d written, %v", n, buf.Len(), err)
	}
	if _, _, err := compress(ctx, sample()); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	buf.Reset()
	if err := encryptUntil(ctx, &buf, sample(), pass); !errors.Is(err, context.Canceled) || buf.Len() != 0 {
		t.Errorf("%d written, %v", buf.Len(), err)
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
