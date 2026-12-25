// Package backup reads and writes encrypted backup files.
//
// A backup holds the database (see store.Dump) and the master secret key, so
// it restores on a new server. The file is a fixed header followed by the
// AES-256-GCM encryption of the gzip-compressed JSON contents. The key is
// derived from a passphrase with Argon2id; its parameters, the salt and the
// nonce are in the header, which is authenticated as additional data.
//
//	magic     8 bytes  "WGSUIBK1"
//	time      4 bytes  Argon2id passes, big endian
//	memory    4 bytes  Argon2id memory in KiB, big endian
//	threads   1 byte   Argon2id parallelism
//	salt     16 bytes
//	nonce    12 bytes
//	sealed   the rest: ciphertext and 16-byte GCM tag
package backup

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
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
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const (
	magic     = "WGSUIBK1"
	saltSize  = 16
	nonceSize = 12
	headerLen = len(magic) + 4 + 4 + 1 + saltSize + nonceSize

	// Format is the version of the JSON contents.
	Format = 1
	// Ext is the file name extension of backups.
	Ext = ".wgsbk"

	// MinPassphrase and MaxPassphrase bound the passphrase, in characters.
	MinPassphrase = 12
	MaxPassphrase = 1024

	// Argon2id parameters for new backups: OWASP's first choice uses less
	// memory; a backup is made rarely, so it can afford more.
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4

	// Limits for reading, so a crafted file cannot make a restore use
	// unbounded memory or time.
	maxArgonTime    = 8
	maxArgonMemory  = 512 * 1024 // KiB = 512 MiB
	maxArgonThreads = 16
	// MaxFileSize is the largest backup file accepted.
	MaxFileSize = 320 << 20
	// MaxContents is the largest size of the uncompressed contents.
	MaxContents = 256 << 20
	// MaxRows and MaxValues bound the database rows and their values in a
	// backup: decoded, each takes many times its size in the file.
	MaxRows   = 2_000_000
	MaxValues = 16_000_000
)

// Variables so tests can use smaller values.
var (
	newParams  = params{argonTime, argonMemory, argonThreads}
	fileLimit  = int64(MaxFileSize)
	plainLimit = int64(MaxContents)
	rowLimit   = MaxRows
	valueLimit = MaxValues
)

var (
	// ErrNotBackup is returned for a file that is not a backup.
	ErrNotBackup = errors.New("backup: not a wireguard-simpleUI backup file")
	// ErrDecrypt is returned for a wrong passphrase or a damaged file; the
	// two cannot be told apart.
	ErrDecrypt = errors.New("backup: wrong passphrase, or the file is damaged")
	// ErrTooLarge is returned for a file over MaxFileSize.
	ErrTooLarge = errors.New("backup: the file is too large")
	// ErrNewer is returned for a backup made by a newer version.
	ErrNewer = errors.New("backup: the file was made by a newer version; upgrade before restoring it")
	// ErrPassphrase is returned for a passphrase outside the length limits.
	ErrPassphrase = fmt.Errorf("backup: the passphrase must be %d to %d characters", MinPassphrase, MaxPassphrase)
)

// Contents is what a backup holds.
type Contents struct {
	Format     int       `json:"format"`
	CreatedAt  time.Time `json:"created_at"`
	AppVersion string    `json:"app_version"`
	// MasterKey is the secret key that seals the secrets in the database.
	MasterKey []byte `json:"master_key"`
	store.Dump
	// AuditOmitted is how many of the oldest audit log entries Encrypt left
	// out, so the backup fits the limits a restore accepts.
	AuditOmitted int `json:"-"`
}

// New makes the contents of a backup of st.
func New(ctx context.Context, st *store.Store, masterKey []byte, appVersion string) (*Contents, error) {
	// Only the newest audit log entries that can fit are read: Encrypt
	// would leave the others out anyway.
	d, err := st.Export(ctx, store.ExportLimits{Rows: rowLimit, Values: valueLimit, Bytes: plainLimit})
	if err != nil {
		return nil, err
	}
	return &Contents{Format: Format, CreatedAt: time.Now().UTC(), AppVersion: appVersion, MasterKey: masterKey,
		Dump: *d, AuditOmitted: d.AuditLeftOut}, nil
}

// CheckPassphrase reports whether p is acceptable for a new backup.
func CheckPassphrase(p string) error {
	n := utf8.RuneCountInString(p)
	if !utf8.ValidString(p) || n < MinPassphrase || n > MaxPassphrase {
		return ErrPassphrase
	}
	return nil
}

type params struct {
	time, memory uint32
	threads      uint8
}

func deriveKey(pass string, salt []byte, p params) []byte {
	return argon2.IDKey([]byte(pass), salt, p.time, p.memory, p.threads, 32)
}

func header(p params, salt, nonce []byte) []byte {
	h := make([]byte, 0, headerLen)
	h = append(h, magic...)
	h = binary.BigEndian.AppendUint32(h, p.time)
	h = binary.BigEndian.AppendUint32(h, p.memory)
	h = append(h, p.threads)
	h = append(h, salt...)
	return append(h, nonce...)
}

// ErrContentsTooLarge is returned for a backup over the limits a restore
// accepts: MaxContents, MaxRows or MaxValues.
var ErrContentsTooLarge = errors.New("backup: the contents are too large")

// Encrypt writes c to w, encrypted with the passphrase. A restore refuses
// contents over MaxContents, MaxRows or MaxValues, so when c is over them
// Encrypt leaves out the oldest audit log entries until it fits, and counts
// them in c.AuditOmitted; contents that do not fit even without the audit
// log are refused.
func Encrypt(w io.Writer, c *Contents, passphrase string) error {
	return encryptUntil(context.Background(), w, c, passphrase)
}

// encryptUntil is Encrypt, ending early once ctx is done.
func encryptUntil(ctx context.Context, w io.Writer, c *Contents, passphrase string) error {
	if err := CheckPassphrase(passphrase); err != nil {
		return err
	}
	if c == nil || len(c.MasterKey) < 32 || c.Tables == nil {
		return errors.New("backup: incomplete contents")
	}
	rows, values := 0, 0
	for _, t := range c.Tables {
		rows += len(t)
		for _, r := range t {
			values += len(r)
		}
	}
	if rows > rowLimit || values > valueLimit {
		if err := trimAudit(c, rows, values, 0); err != nil {
			return err
		}
	}
	plain, size, err := compress(ctx, c)
	if err != nil {
		return err
	}
	if size > plainLimit {
		if err := trimAudit(c, 0, 0, size); err != nil {
			return err
		}
		if plain, size, err = compress(ctx, c); err != nil {
			return err
		}
		if size > plainLimit {
			return fmt.Errorf("%w: %d MiB; a backup holds at most %d MiB", ErrContentsTooLarge, size>>20, plainLimit>>20)
		}
	}
	return seal(untilDone{ctx, w}, plain, passphrase)
}

// OmittedNote says how many audit log entries Encrypt left out, or is empty
// when it left out none.
func (c *Contents) OmittedNote() string {
	if c.AuditOmitted == 0 {
		return ""
	}
	return fmt.Sprintf("the %d oldest audit log entries were left out to fit the backup limits", c.AuditOmitted)
}

// compress returns the gzip-compressed JSON of c and its size uncompressed,
// or an error once ctx is done.
func compress(ctx context.Context, c *Contents) ([]byte, int64, error) {
	var plain bytes.Buffer
	zw := gzip.NewWriter(&plain)
	cw := &countWriter{w: untilDone{ctx, zw}}
	if err := json.NewEncoder(cw).Encode(c); err != nil {
		return nil, 0, err
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}
	return plain.Bytes(), cw.n, nil
}

// trimAudit leaves out the oldest audit log entries of c until its rows,
// values and size (uncompressed, 0 if not known) are within the limits.
func trimAudit(c *Contents, rows, values int, size int64) error {
	audit := slices.Clone(c.Tables["audit_log"])
	slices.SortStableFunc(audit, func(a, b map[string]any) int { return cmp.Compare(auditTime(a), auditTime(b)) })
	n := 0
	for ; n < len(audit) && (rows > rowLimit || values > valueLimit || size > plainLimit); n++ {
		rows--
		values -= len(audit[n])
		if size > 0 {
			b, err := json.Marshal(audit[n])
			if err != nil {
				return err
			}
			size -= int64(len(b))
		}
	}
	if rows > rowLimit || values > valueLimit || size > plainLimit {
		return fmt.Errorf("%w: a backup holds at most %d rows, %d values and %d MiB, even without the audit log",
			ErrContentsTooLarge, rowLimit, valueLimit, plainLimit>>20)
	}
	if n > 0 {
		c.Tables["audit_log"] = audit[n:]
		c.AuditOmitted += n
	}
	return nil
}

// auditTime returns the time of an audit log row.
func auditTime(row map[string]any) int64 {
	switch v := row["at"].(type) {
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	case float64:
		return int64(v)
	}
	return 0
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// checkShape scans JSON contents before they are decoded: their nesting
// is no deeper than a backup's (contents, tables, rows of a table, values
// of a row), and they hold at most rowLimit rows and valueLimit values.
// Decoding allocates for objects, their members and the elements of arrays
// (values of the wrong type become empty), so it then uses memory in
// proportion to those limits rather than to the size of the contents.
func checkShape(raw []byte) error {
	const (
		maxDepth = 4
		slack    = 64 // the members of the contents and of their tables
	)
	var open [maxDepth]byte // the kind of each open object or array
	depth, objects, members, elements := 0, 0, 0, 0
	inString, escaped, first := false, false, false
	for _, b := range raw {
		if inString {
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
			continue
		}
		if first && b != ' ' && b != '\t' && b != '\n' && b != '\r' {
			// The first element of an array, unless it is empty.
			first = false
			if b != ']' {
				elements++
			}
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			if depth++; depth > maxDepth {
				return errors.New("backup: invalid contents: nested too deeply")
			}
			open[depth-1] = b
			if b == '{' {
				objects++
			} else {
				first = true
			}
		case '}', ']':
			if depth--; depth < 0 {
				return errors.New("backup: invalid contents")
			}
		case ':':
			members++
		case ',':
			if depth > 0 && open[depth-1] == '[' {
				elements++
			}
		}
	}
	if objects > rowLimit+2 || elements > rowLimit+slack || members > valueLimit+slack {
		return fmt.Errorf("%w: a backup holds at most %d rows and %d values", ErrContentsTooLarge, rowLimit, valueLimit)
	}
	return nil
}

// seal encrypts compressed contents and writes the file.
func seal(w io.Writer, plain []byte, passphrase string) error {
	p := newParams
	salt, nonce := make([]byte, saltSize), make([]byte, nonceSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	gcm, err := newGCM(deriveKey(passphrase, salt, p))
	if err != nil {
		return err
	}
	h := header(p, salt, nonce)
	sealed := gcm.Seal(nil, nonce, plain, h)
	if _, err := w.Write(h); err != nil {
		return err
	}
	_, err = w.Write(sealed)
	return err
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Decrypt reads a backup from r and checks it. Database rows are checked
// against the schema later, by store.Import.
func Decrypt(r io.Reader, passphrase string) (*Contents, error) {
	data, err := io.ReadAll(io.LimitReader(r, fileLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > fileLimit {
		return nil, ErrTooLarge
	}
	if len(data) < headerLen || string(data[:len(magic)]) != magic {
		return nil, ErrNotBackup
	}
	h := data[:headerLen]
	rest := h[len(magic):]
	p := params{
		time:    binary.BigEndian.Uint32(rest[0:4]),
		memory:  binary.BigEndian.Uint32(rest[4:8]),
		threads: rest[8],
	}
	if p.time < 1 || p.time > maxArgonTime || p.memory < 8*uint32(p.threads) || p.memory > maxArgonMemory ||
		p.threads < 1 || p.threads > maxArgonThreads {
		return nil, ErrNotBackup
	}
	salt := rest[9 : 9+saltSize]
	nonce := rest[9+saltSize:]
	gcm, err := newGCM(deriveKey(passphrase, salt, p))
	if err != nil {
		return nil, err
	}
	// Decrypted in place: the file can be large.
	plain, err := gcm.Open(data[headerLen:headerLen], nonce, data[headerLen:], h)
	if err != nil {
		return nil, ErrDecrypt
	}
	zr, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, ErrDecrypt
	}
	raw, err := io.ReadAll(io.LimitReader(zr, plainLimit+1))
	if err != nil {
		return nil, ErrDecrypt
	}
	if int64(len(raw)) > plainLimit {
		return nil, ErrContentsTooLarge
	}
	if err := checkShape(raw); err != nil {
		return nil, err
	}
	// Check the format first, so a file from a newer version says so rather
	// than failing on a field this version does not know.
	var probe struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("backup: invalid contents: %w", err)
	}
	if probe.Format > Format {
		return nil, ErrNewer
	}
	if probe.Format != Format {
		return nil, fmt.Errorf("backup: unsupported format %d", probe.Format)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // store.Import needs exact integers
	dec.DisallowUnknownFields()
	var c Contents
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("backup: invalid contents: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("backup: unexpected data after the contents")
	}
	if len(c.MasterKey) < 32 || len(c.MasterKey) > 1024 {
		return nil, errors.New("backup: the secret key in the file is invalid")
	}
	if c.Tables == nil {
		return nil, errors.New("backup: the file holds no data")
	}
	if !versionRe.MatchString(c.AppVersion) {
		c.AppVersion = "unknown"
	}
	return &c, nil
}

// versionRe matches the versions a backup can name; others are not shown.
var versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// fileRe matches the names of scheduled and downloaded backups: the time,
// and a random part (not in the names of backups made before 0.7.3).
var fileRe = regexp.MustCompile(`^wireguard-simpleui-backup-(\d{8}-\d{6})(-[0-9a-f]{8})?\.wgsbk$`)

// FileName returns a new name for a backup made at t. A random part makes
// it unpredictable, so no one can take it ahead in a shared directory.
func FileName(t time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("wireguard-simpleui-backup-%s-%x%s", t.UTC().Format("20060102-150405"), b, Ext)
}

// FileTime returns the time in the name of a backup made by FileName.
func FileTime(name string) (time.Time, bool) {
	m := fileRe.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse("20060102-150405", m[1])
	return t, err == nil
}

// WriteFile writes an encrypted backup to path, which must not exist yet.
// The file is readable by its owner only, and there once it is complete.
func WriteFile(ctx context.Context, path string, c *Contents, passphrase string) error {
	return secure.WriteNew(path, func(w io.Writer) error {
		if err := encryptUntil(ctx, w, c, passphrase); err != nil {
			return err
		}
		return ctx.Err()
	})
}

// untilDone is a writer that fails once its context is done.
type untilDone struct {
	ctx context.Context
	w   io.Writer
}

func (u untilDone) Write(p []byte) (int, error) {
	n := 0
	for part := range slices.Chunk(p, 1<<20) {
		if err := u.ctx.Err(); err != nil {
			return n, err
		}
		m, err := u.w.Write(part)
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// ReadFile decrypts the backup at path.
func ReadFile(path, passphrase string) (*Contents, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Decrypt(f, passphrase)
}

// FutureSlack is how far after the current time the time in a backup's
// name may be. A backup dated later (the clock was wrong when it was made,
// or it was not made here) is left out by List and Prune: it would count
// as the newest and keep new backups from being made, or push real ones
// out of the number to keep.
const FutureSlack = time.Hour

// List returns the backups in dir named by FileName, newest first,
// leaving out those dated more than FutureSlack after now. Only files that
// this process could have written count: regular files of its user that
// no one else may read or write (WriteFile makes them so), that were last
// written after the time in their name, and that begin like a backup. A file
// with several names in dir counts once, by the newest of them that passes
// these checks. Files others put in a shared directory, by linking files
// of this user, neither delay the next backup nor make Prune remove real
// ones.
func List(dir string, now time.Time) ([]os.FileInfo, error) {
	l, err := list(dir)
	if err != nil {
		return nil, err
	}
	out := l.files[:0]
	for _, fi := range l.files {
		if t, _ := FileTime(fi.Name()); !t.After(now.Add(FutureSlack)) {
			out = append(out, fi)
		}
	}
	return out, nil
}

// Future returns the names of the backups in dir that List leaves out
// because of their date.
func Future(dir string, now time.Time) ([]string, error) {
	l, err := list(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, fi := range l.files {
		if t, _ := FileTime(fi.Name()); t.After(now.Add(FutureSlack)) {
			out = append(out, fi.Name())
		}
	}
	return out, nil
}

// Ignored returns the names of files in dir that are named like backups, but
// that List leaves out: they belong to another user, others may read or write
// them, or they do not look like the backup their name says, as they were last
// written before that time, or do not begin like a backup. Prune removes them
// only as further names of a backup it removes.
func Ignored(dir string) ([]string, error) {
	l, err := list(dir)
	if err != nil {
		return nil, err
	}
	return l.ignored, nil
}

// unfinishedAge is how long after the last write a file that WriteFile did not
// complete is removed: nobody writes it any more.
const unfinishedAge = time.Hour

var unfinishedRe = regexp.MustCompile(`^\.wireguard-simpleui-[A-Za-z0-9-]+\` + Ext + `-[0-9]+$`)

// Interrupted returns when a process that was killed while it wrote a backup
// made by FileName to dir wrote last, if that is less than unfinishedAge ago.
// One of another process that runs looks the same.
func Interrupted(dir string, now time.Time) (at time.Time, ok bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return at, false
	}
	for _, e := range entries {
		if !unfinishedRe.MatchString(e.Name()) || !strings.HasPrefix(e.Name(), ".wireguard-simpleui-backup-") {
			continue
		}
		// Not a link that somebody else made to a file of this user.
		fi, err := e.Info()
		if err != nil || !own(fi) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
			continue
		}
		if t := fi.ModTime(); now.Sub(t).Abs() < unfinishedAge && t.After(at) {
			at, ok = t, true
		}
	}
	return at, ok
}

// RemoveUnfinished removes the files in dir that WriteFile did not complete
// because the process was killed meanwhile.
func RemoveUnfinished(dir string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !unfinishedRe.MatchString(e.Name()) {
			continue
		}
		if fi, err := e.Info(); err != nil || !own(fi) || now.Sub(fi.ModTime()) < unfinishedAge {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// listing is what list found in a directory.
type listing struct {
	files   []os.FileInfo       // the backups, one name per file, newest first
	other   map[string][]string // name in files -> its other names in dir
	ignored []string
}

type inode struct{ dev, ino uint64 }

func list(dir string) (*listing, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	l := &listing{other: map[string][]string{}}
	seen := map[inode]int{} // -> index in l.files
	links := map[inode][]string{}
	for _, e := range entries {
		if !e.Type().IsRegular() || !fileRe.MatchString(e.Name()) {
			continue
		}
		t, ok := FileTime(e.Name())
		if !ok {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if !own(fi) {
			// One of another user or that others may read or write, as all
			// are on a share that shows every file with the same owner or
			// permissions.
			l.ignored = append(l.ignored, e.Name())
			continue
		}
		// A backup is last written after the time in its name; no one else
		// can set the modification time of this user's files. A link
		// someone made to an older backup under a newer name would
		// otherwise count as a backup of that time, and so would a link
		// to another file of this user that begins differently.
		st := fi.Sys().(*syscall.Stat_t)
		key := inode{uint64(st.Dev), uint64(st.Ino)} //nolint:unconvert // the field types differ between platforms
		if fi.ModTime().Before(t.Add(-time.Minute)) || !isBackup(filepath.Join(dir, e.Name()), st) {
			l.ignored = append(l.ignored, e.Name())
			links[key] = append(links[key], e.Name())
			continue
		}
		if i, ok := seen[key]; ok {
			// Another name of a file already listed: the newest counts.
			// A backup is last written after the time in its name, so
			// another name can make it look at most a minute newer, and
			// never older, which would have it pruned early.
			prev := l.files[i]
			if pt, _ := FileTime(prev.Name()); t.After(pt) || t.Equal(pt) && e.Name() > prev.Name() {
				l.files[i] = fi
				l.other[fi.Name()] = append(l.other[prev.Name()], prev.Name())
				delete(l.other, prev.Name())
			} else {
				l.other[prev.Name()] = append(l.other[prev.Name()], e.Name())
			}
			continue
		}
		seen[key] = len(l.files)
		l.files = append(l.files, fi)
	}
	// Names left out that are another name of a backup go with it when it
	// is pruned, so that they do not keep its space in use.
	for key, names := range links {
		if i, ok := seen[key]; ok {
			l.other[l.files[i].Name()] = append(l.other[l.files[i].Name()], names...)
		}
	}
	// Newest first, by the time in the name.
	slices.SortFunc(l.files, func(a, b os.FileInfo) int {
		ta, _ := FileTime(a.Name())
		tb, _ := FileTime(b.Name())
		return cmp.Or(tb.Compare(ta), strings.Compare(b.Name(), a.Name()))
	})
	return l, nil
}

// isBackup reports whether the file at path, which must still be the file
// st describes, begins like a backup.
func isBackup(path string, st *syscall.Stat_t) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if fst, ok := fi.Sys().(*syscall.Stat_t); !ok || fst.Dev != st.Dev || fst.Ino != st.Ino {
		return false
	}
	var b [len(magic)]byte
	_, err = io.ReadFull(f, b[:])
	return err == nil && string(b[:]) == magic
}

// own reports whether fi is a regular file of this process's user that no
// one else may read or write.
func own(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 == 0 && int(st.Uid) == os.Geteuid()
}

// Prune removes all but the newest keep backups in dir, as List returns
// them, with all their names in dir. Only files named like backups are
// touched, and never one dated after now, nor one List ignores unless it
// is another name of a backup that is removed.
func Prune(dir string, keep int, now time.Time) (removed []string, err error) {
	l, err := list(dir)
	if err != nil {
		return nil, err
	}
	i := 0
	for _, fi := range l.files {
		if t, _ := FileTime(fi.Name()); t.After(now.Add(FutureSlack)) {
			continue
		}
		i++
		if i <= keep {
			continue
		}
		for _, name := range append([]string{fi.Name()}, l.other[fi.Name()]...) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return removed, err
			}
			removed = append(removed, name)
		}
	}
	return removed, nil
}
