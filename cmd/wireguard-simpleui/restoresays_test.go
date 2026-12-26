package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// What a restore says about the keys, the data that is there and the workers,
// before and after it, is what happens: with the key of a new server, another one,
// the same one, and one that is configured.
func TestRestoreSays(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	key := startServer(t, src, "laptop")
	st, err := store.Open(ctx, "sqlite", "", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateLocation(ctx, &store.Location{Name: "fra", Enabled: true, Settings: "{}", TLSPin: strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	file := makeBackup(t, src)
	sentences := []string{
		"The backup's secret key will be installed as", "will be replaced by the backup's key",
		"It holds data now", "It is saved first in", "It is NOT saved first",
		"The backup's secret key was written to", "Before that, configure the secret key in",
		"1 worker(s) joined when the backup was made", "Every worker (1) will have to join again",
		"warning: the data has locations",
	}
	same := base64.StdEncoding.EncodeToString(key)
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	for _, c := range []struct {
		name       string
		there      bool   // a server with another key
		configured string // the key, in the environment
		change     func(o *restoreOptions, dir string)
		mode       string
		says       []int
		file, out  bool // the key of the backup is then secret.key, the file of -key-out
		details    string
	}{
		{name: "new", says: []int{0, 7, 9}, file: true},
		{name: "another key", there: true, says: []int{1, 2, 3, 7, 9}, file: true},
		{name: "not saved first", there: true, change: func(o *restoreOptions, _ string) { o.noSafetyCopy = true }, says: []int{1, 2, 4, 7, 9}, file: true},
		{name: "a copy of the key", change: func(o *restoreOptions, d string) { o.keyOut = filepath.Join(d, "key.out") }, says: []int{0, 5, 7, 9}, file: true, out: true},
		{name: "configured", configured: other, change: func(o *restoreOptions, d string) { o.keyOut = filepath.Join(d, "key.out") }, says: []int{5, 6, 7, 9}, out: true},
		{name: "the same configured", configured: same, says: []int{7, 9}},
		{name: "the same configured, and a copy", configured: same, change: func(o *restoreOptions, d string) { o.keyOut = filepath.Join(d, "key.out") }, says: []int{5, 7, 9}, out: true},
		{name: "a main server", mode: "main", says: []int{0, 7}, file: true},
		{name: "workers join again", mode: "main", change: func(o *restoreOptions, _ string) { o.rejoinWorkers = true }, says: []int{0, 8}, file: true, details: "; workers must join again"},
	} {
		dir := t.TempDir()
		if c.there {
			startServer(t, dir, "phone")
		}
		out := cli(t, dir)
		t.Setenv("WGSUI_SECRET_KEY", c.configured)
		if c.configured == "" {
			os.Unsetenv("WGSUI_SECRET_KEY")
		}
		t.Setenv("WGSUI_CLUSTER_MODE", c.mode)
		if c.mode == "" {
			os.Unsetenv("WGSUI_CLUSTER_MODE")
		}
		o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}
		if c.change != nil {
			c.change(&o, dir)
		}
		if err := runRestore(o); err != nil {
			t.Fatalf("%s: %v\n%s", c.name, err, out)
		}
		for i, s := range sentences {
			if got := strings.Contains(out.String(), s); got != slices.Contains(c.says, i) {
				t.Errorf("%s: says %q: %t\n%s", c.name, s, got, out)
			}
		}
		got, clients, _ := state(t, dir)
		if (got == same) != c.file || !c.file && got != "" || len(clients) != 1 || clients[0] != "laptop" {
			t.Errorf("%s: key file %t, %q", c.name, got == same, clients)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "key.out"))
		if (strings.TrimSpace(string(b)) == same) != c.out {
			t.Errorf("%s: -key-out %q", c.name, b)
		}
		st, err := store.Open(ctx, "sqlite", "", dir)
		if err != nil {
			t.Fatal(err)
		}
		es, _, err := st.ListAudit(ctx, store.AuditFilter{Actions: []string{"backup.restored"}}, 5, 0)
		st.Close()
		if err != nil || len(es) != 1 || !strings.HasPrefix(es[0].Details, "backup made ") || strings.HasSuffix(es[0].Details, "; workers must join again") != (c.details != "") {
			t.Errorf("%s: %v %v", c.name, es, err)
		}
	}
}

// A service that runs is never ruled out by -force where its lock says that it
// runs; a record of one that is gone is, and that is said.
func TestRestoreForce(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	dir := t.TempDir()
	startServer(t, dir, "phone")
	out := cli(t, dir)
	o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: file, force: true}
	lock, err := lockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "the service is running") {
		t.Fatalf("while a service runs: %v\n%s", err, out)
	}
	lock.Close()
	if _, clients, _ := state(t, dir); len(clients) != 1 || clients[0] != "phone" {
		t.Fatalf("%q", clients)
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	self, space := core.Here()
	for _, in := range []*store.Instance{{ID: "gone", Host: self, PID: 1 << 22, Space: space, At: time.Now().Unix()}, {ID: "far", Host: "elsewhere", PID: 7, At: time.Now().Unix()}} {
		if err := st.MarkRunning(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	out.Reset()
	if err := runRestore(o); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Ignoring the record of process 4194304 of this host, which no longer runs.", "warning: a service using this database (on elsewhere, process 7)"} {
		if strings.Count(out.String(), s) != 1 {
			t.Errorf("%q is not said once:\n%s", s, out)
		}
	}
	// The confirmation cannot come from where the passphrase comes from.
	o.passFile, o.yes = "-", false
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "add -yes") {
		t.Errorf("both from standard input: %v", err)
	}
}
