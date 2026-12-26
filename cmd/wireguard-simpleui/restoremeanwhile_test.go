package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// onRead calls do when the confirmation is read, and gives it.
type onRead struct {
	do func()
	r  *strings.Reader
}

func (o *onRead) Read(p []byte) (int, error) {
	if o.do != nil {
		o.do()
		o.do = nil
	}
	return o.r.Read(p)
}

// A server of another host that fills the database while the restore waits for
// the confirmation is not wiped: neither while it runs, nor, where there was
// no database before, after it stopped.
func TestRestoreFilledMeanwhile(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	for _, runs := range []bool{true, false} {
		dst, other := t.TempDir(), t.TempDir()
		dsn := "file:" + filepath.Join(t.TempDir(), "shared.db")
		environment := func(dir string) {
			t.Setenv("WGSUI_DATA_DIR", dir)
			t.Setenv("WGSUI_DB_DSN", dsn)
		}
		out := cli(t, dst)
		environment(dst)
		isTerminal = func() bool { return true }
		stdin = &onRead{r: strings.NewReader("restore\n"), do: func() {
			environment(other)
			serve(t, "phone")
			if runs {
				st, err := store.Open(context.Background(), "sqlite", dsn, other)
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				if err := st.MarkRunning(context.Background(), &store.Instance{ID: "other", Host: "vpn2.example.com", PID: 42, At: 1}); err != nil {
					t.Fatal(err)
				}
			}
			environment(dst)
		}}
		err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file})
		if err == nil || !strings.Contains(err.Error(), "changed") {
			t.Errorf("runs %t: %v\n%s", runs, err, out)
		}
		if files, _ := filepath.Glob(filepath.Join(dst, "secret.key*")); len(files) > 0 {
			t.Errorf("runs %t: left behind %q", runs, files)
		}
		environment(other)
		if _, got := serve(t, ""); len(got) != 1 || got[0] != "phone" {
			t.Errorf("runs %t: %q", runs, got)
		}
	}
}

// Neither the data nor the key of before is lost, and nothing else is changed,
// when a restore cannot write one of its files.
func TestRestoreCannotWrite(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	for _, c := range []struct {
		name, says string
		prepare    func(t *testing.T, dir string, o *restoreOptions)
	}{
		{"-key-out", "-key-out", func(t *testing.T, _ string, o *restoreOptions) {
			o.keyOut = filepath.Join(t.TempDir(), "none", "restored.key")
		}},
		{"the copy of the data", "cannot be saved first", func(t *testing.T, dir string, _ *restoreOptions) {
			if err := os.WriteFile(filepath.Join(dir, "backups"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		dir := t.TempDir()
		startServer(t, dir, "phone")
		out := cli(t, dir)
		before, _, _ := state(t, dir)
		o := restoreOptions{passFile: passFile(t, testPass), file: file, yes: true}
		c.prepare(t, dir, &o)
		err := runRestore(o)
		key, clients, _ := state(t, dir)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
		if key != before || len(clients) != 1 || clients[0] != "phone" {
			t.Errorf("%s: %q, same key %t", c.name, clients, key == before)
		}
	}
}
