package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// useDB points the commands at dataDir and at the database server of the
// tests, whose database is then empty; without a server it skips.
func useDB(t *testing.T, dataDir string) (out *bytes.Buffer, dsn string) {
	t.Helper()
	driver, dsn := os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN")
	if driver == "" || driver == "sqlite" {
		t.Skip("needs a database server")
	}
	storetest.Open(t).Close()
	out = cli(t, dataDir)
	t.Setenv("WGSUI_DB_DRIVER", driver)
	t.Setenv("WGSUI_DB_DSN", dsn)
	return out, dsn
}

func loadConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// serve starts the service that the environment describes, up to its checks,
// adds a client, stops it, and returns its key and clients.
func serve(t *testing.T, client string) (key []byte, clients []string) {
	t.Helper()
	ctx := context.Background()
	cfg := loadConfig(t)
	key, err := secure.LoadOrCreateMasterKey(filepath.Join(cfg.DataDir, "secret.key"), cfg.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	st := initService(t, cfg, key)
	defer st.Close()
	if client != "" {
		if err := st.CreateClient(ctx, &store.Client{Name: client, PublicKey: client + "-pub", Addresses: []string{"10.8.0.9/32"}}); err != nil {
			t.Fatal(err)
		}
	}
	cs, err := st.ListClients(ctx, store.ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		clients = append(clients, c.Name)
	}
	return key, clients
}

// lossyRelay returns the DSN of the database at dsn through a relay. The
// connection that restores ends at the statement that has at in it: before
// the database gets it, or once it has answered it.
func lossyRelay(t *testing.T, dsn, at string, answered bool) (through string, hit func() bool) {
	t.Helper()
	addrs := regexp.MustCompile(`[\w.-]+:\d+`).FindAllString(dsn, -1)
	to := addrs[len(addrs)-1]
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	done := false
	relay := func(c net.Conn) {
		defer c.Close()
		db, err := net.Dial("tcp", to)
		if err != nil {
			return
		}
		defer db.Close()
		end := make(chan struct{})
		go func() {
			defer db.Close()
			defer c.Close()
			buf, restores := make([]byte, 1<<16), false
			for {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				said := bytes.ToLower(buf[:n])
				restores = restores || bytes.Contains(said, []byte("delete from app_users"))
				if restores && bytes.Contains(said, []byte(at)) && (at != "commit" || n < 64) {
					mu.Lock()
					first := !done
					done = true
					mu.Unlock()
					if first && !answered {
						return
					} else if first {
						close(end)
					}
				}
				if _, err := db.Write(buf[:n]); err != nil {
					return
				}
			}
		}()
		buf := make([]byte, 1<<16)
		for {
			n, err := db.Read(buf)
			if err != nil {
				return
			}
			select {
			case <-end:
				return
			default:
			}
			if _, err := io.Copy(c, bytes.NewReader(buf[:n])); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go relay(c)
		}
	}()
	return strings.Replace(dsn, to, l.Addr().String(), 1), func() bool {
		mu.Lock()
		defer mu.Unlock()
		return done
	}
}

// When the connection breaks during a restore, the data is either that of
// before or that of the backup, the command says as much as can be known, no
// key that may be needed is gone, and restoring again brings it to an end.
func TestRestoreConnectionLost(t *testing.T) {
	src := t.TempDir()
	backupKey := startServer(t, src, "laptop")
	file := makeBackup(t, src)
	for _, c := range []struct {
		name, at string
		answered bool
		unsure   bool
		has      string // what the database has then
	}{
		{"while it is emptied", "delete from app_settings", false, false, "phone"},
		{"while it is filled", "insert into clients", true, false, "phone"},
		{"before the commit", "commit", false, true, "phone"},
		{"after the commit", "commit", true, true, "laptop"},
	} {
		for _, keyOut := range []bool{false, true} {
			t.Run(c.name+map[bool]string{true: " with -key-out"}[keyOut], func(t *testing.T) {
				dir := t.TempDir()
				out, dsn := useDB(t, dir)
				before, _ := serve(t, "phone")
				keyPath := filepath.Join(dir, "secret.key")
				through, hit := lossyRelay(t, dsn, c.at, c.answered)
				t.Setenv("WGSUI_DB_DSN", through)
				o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}
				if keyOut {
					o.keyOut = filepath.Join(t.TempDir(), "restored.key")
				}
				err := runRestore(o)
				if err == nil || !hit() {
					t.Fatalf("%v, lost %t\n%s", err, hit(), out)
				}
				if unsure := strings.Contains(err.Error(), "not known whether"); unsure != c.unsure || unsure == strings.Contains(err.Error(), "no data was changed") {
					t.Errorf("says %v", err)
				}
				if strings.Contains(out.String(), "Restored") {
					t.Errorf("says %s", out)
				}
				if now, _, err := currentKey(loadConfig(t)); err != nil || !bytes.Equal(now, before) {
					t.Errorf("the key in use changed: %v", err)
				}
				keys := []string{keyPath + ".restoring"}
				if keyOut {
					keys = append(keys, o.keyOut)
				}
				for _, k := range keys {
					if _, lerr := os.Lstat(k); (lerr == nil) != c.unsure || strings.Contains(err.Error(), k) != c.unsure {
						t.Errorf("%s: %v; says %v", k, lerr, err)
					}
				}

				t.Setenv("WGSUI_DB_DSN", dsn)
				if c.has == "phone" {
					if _, got := serve(t, ""); len(got) != 1 || got[0] != "phone" {
						t.Errorf("%q", got)
					}
				} else {
					// The service says what to do, and so does the restore:
					// the key in use is not that of the data.
					if hint, err := afterRestore(context.Background(), loadConfig(t), keyPath); err != nil || !strings.Contains(hint, "has the data of its backup already") {
						t.Errorf("%q, %v", hint, err)
					}
					if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "-no-safety-copy") {
						t.Errorf("%v", err)
					}
					o.noSafetyCopy = true
				}
				if err := runRestore(o); err != nil {
					t.Fatalf("again: %v\n%s", err, out)
				}
				if now, got := serve(t, ""); len(got) != 1 || got[0] != "laptop" || !bytes.Equal(now, backupKey) {
					t.Errorf("%q", got)
				}
				if left, _ := filepath.Glob(filepath.Join(dir, "*.restoring*")); len(left) > 0 {
					t.Errorf("left behind: %q", left)
				}
				// The key and the data of before are kept.
				old, _ := filepath.Glob(filepath.Join(dir, "secret.key.replaced-*"))
				copies, _ := filepath.Glob(filepath.Join(dir, "backups", "*before-restore*"))
				if len(old) == 0 || len(copies) == 0 {
					t.Errorf("kept %q %q", old, copies)
				}
			})
		}
	}
}
