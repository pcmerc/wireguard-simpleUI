package store_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A restore whose connection is lost at the end does not say that nothing was
// changed: here, the database has the data.
func TestImportLostCommit(t *testing.T) {
	driver, dsn := os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN")
	if driver == "" || driver == "sqlite" {
		t.Skip("needs a database server")
	}
	ctx := context.Background()
	s := storetest.Open(t)
	if err := s.SetSetting(ctx, "from", "the backup"); err != nil {
		t.Fatal(err)
	}
	d, err := s.Export(ctx, store.ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, "from", "now"); err != nil {
		t.Fatal(err)
	}

	addr := regexp.MustCompile(`[\w.-]+:\d+`).FindAllString(dsn, -1)
	to := addr[len(addr)-1]
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go losesCommit(c, to)
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	lossy, err := store.OpenExisting(ctx, driver, regexp.MustCompile(regexp.QuoteMeta(to)).ReplaceAllString(dsn, "127.0.0.1:"+port), "")
	if err != nil {
		t.Fatal(err)
	}
	defer lossy.Close()
	if err := lossy.Import(ctx, d, nil); !errors.Is(err, store.ErrUnsure) {
		t.Errorf("%v", err)
	}
	if v, _, err := s.GetSetting(ctx, "from"); v != "the backup" || err != nil {
		t.Errorf("%q, %v", v, err)
	}
	// What the database refuses is known.
	d.Tables["app_settings"] = append(d.Tables["app_settings"], d.Tables["app_settings"][0])
	if err := lossy.Import(ctx, d, nil); err == nil || errors.Is(err, store.ErrUnsure) {
		t.Errorf("%v", err)
	}
}

// losesCommit passes on what c and the database at to say, and closes the
// connection when the database answers the commit of an import.
func losesCommit(c net.Conn, to string) {
	defer c.Close()
	db, err := net.Dial("tcp", to)
	if err != nil {
		return
	}
	defer db.Close()
	commit := make(chan struct{})
	go func() {
		defer db.Close()
		buf, wiped := make([]byte, 1<<16), false
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			wiped = wiped || bytes.Contains(buf[:n], []byte("DELETE FROM app_users"))
			if wiped && n < 64 && bytes.Contains(bytes.ToLower(buf[:n]), []byte("commit")) {
				close(commit)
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
		case <-commit:
			return
		default:
		}
		if _, err := io.Copy(c, bytes.NewReader(buf[:n])); err != nil {
			return
		}
	}
}
