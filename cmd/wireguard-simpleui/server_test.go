package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// writePair writes a new certificate with the serial number and its key to
// the files, and returns them.
func writePair(t *testing.T, cert, key string, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "vpn.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"vpn.example.com"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	replaceFile(t, cert, certPEM)
	replaceFile(t, key, keyPEM)
	return certPEM, keyPEM
}

// replaceFile puts a new file in the place of name, as programs that renew
// certificates do.
func replaceFile(t *testing.T, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(name+".new", b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name+".new", name); err != nil {
		t.Fatal(err)
	}
}

// Renewed certificate files are used without a restart, and a pair that does
// not fit leaves the last one in use.
func TestCertificateFiles(t *testing.T) {
	defer func(d time.Duration) { certificateEvery = d }(certificateEvery)
	certificateEvery = 0
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	if _, err := certificateFiles(cert, key, log); err == nil {
		t.Fatal("started without files")
	}
	c1, k1 := writePair(t, cert, key, 1)
	get, err := certificateFiles(cert, key, log)
	if err != nil {
		t.Fatal(err)
	}
	serial := func(what string, want int64) {
		t.Helper()
		for range 2 {
			c, err := get(nil)
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if got := c.Leaf.SerialNumber.Int64(); got != want {
				t.Fatalf("%s: certificate %d, want %d", what, got, want)
			}
		}
	}
	serial("at the start", 1)
	c2, k2 := writePair(t, cert, key, 2)
	serial("renewed", 2)
	// The files are written one after the other.
	replaceFile(t, cert, c1)
	serial("with a key that does not fit", 2)
	if n := strings.Count(out.String(), "cannot be used"); n != 1 {
		t.Errorf("logged %d times: %s", n, out.String())
	}
	replaceFile(t, key, k1)
	serial("with both files", 1)
	// The same time and size, in another file.
	st, err := os.Stat(cert)
	if err != nil {
		t.Fatal(err)
	}
	replaceFile(t, cert, c2)
	replaceFile(t, key, k2)
	for _, f := range []string{cert, key} {
		if err := os.Chtimes(f, st.ModTime(), st.ModTime()); err != nil {
			t.Fatal(err)
		}
	}
	serial("with the old time", 2)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	serial("without a key", 2)
	replaceFile(t, cert, c1)
	replaceFile(t, key, k1)
	serial("again", 1)
	// What made them unusable, such as their permissions, was put right
	// without a change that shows.
	for i, b := range [][]byte{bytes.Repeat([]byte("x"), len(k2)), k2} {
		if i == 0 {
			replaceFile(t, cert, c2)
			replaceFile(t, key, b)
			if err := os.Chtimes(key, st.ModTime(), st.ModTime()); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			serial("with an unusable key", 1)
			if n := strings.Count(out.String(), "cannot be used"); n != 1 {
				t.Errorf("logged %d times: %s", n, out.String())
			}
			continue
		}
		if err := errors.Join(os.WriteFile(key, b, 0o600), os.Chtimes(key, st.ModTime(), st.ModTime())); err != nil {
			t.Fatal(err)
		}
		serial("put right", 2)
	}
	replaceFile(t, cert, c1)
	replaceFile(t, key, k1)
	serial("back again", 1)
	// Not more often than this.
	certificateEvery = time.Hour
	replaceFile(t, cert, c2)
	replaceFile(t, key, k2)
	serial("too early", 1)

	replaceFile(t, cert, c1)
	if _, err := certificateFiles(cert, key, log); err == nil {
		t.Fatal("started with a key that does not fit")
	}
	if strings.Contains(out.String(), "PRIVATE") {
		t.Error("a key in the log")
	}
}

// TestServerProcess is the server process of TestServer.
func TestServerProcess(t *testing.T) {
	if os.Getenv("WGSUI_TEST_SERVER_PROCESS") != "1" {
		t.Skip("started by TestServer")
	}
	if err := run(os.Getenv("WGSUI_TEST_SERVER_CONFIG")); err != nil {
		os.Stderr.WriteString("error: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(0)
}

// output collects what a process writes.
type output struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *output) read(r io.Reader) {
	for s := bufio.NewScanner(r); s.Scan(); {
		o.mu.Lock()
		o.b.WriteString(s.Text() + "\n")
		o.mu.Unlock()
	}
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// TestServer runs the program with a configuration file, as a server with
// certificate files, and stops it.
func TestServer(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server process")
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	roots := x509.NewCertPool()
	pair := func(serial int64) {
		c, _ := writePair(t, cert, key, serial)
		roots.AppendCertsFromPEM(c)
	}
	pair(1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	conf := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(conf, []byte(`
listen: `+addr+`
base_url: https://vpn.example.com
data_dir: `+filepath.Join(dir, "data")+`
tls: {mode: file, cert_file: `+cert+`, key_file: `+key+`}
wireguard: {implementation: mock}
auth:
  providers:
    - {id: github, type: github, client_id: x, client_secret: x, allowed_orgs: [example], auto_create: true, default_role: Viewers}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestServerProcess$")
	cmd.Env = append(os.Environ(), "WGSUI_TEST_SERVER_PROCESS=1", "WGSUI_TEST_SERVER_CONFIG="+conf)
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	var out output
	go out.read(pr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	defer cmd.Process.Kill() //nolint:errcheck // it ended, or must
	serial := func() int64 {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: "vpn.example.com"})
		if err != nil {
			return 0
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	wait := func(want int64) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); serial() != want; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("no certificate %d: %s", want, out.String())
			}
		}
	}
	wait(1)
	pair(2)
	wait(2)
	if s := out.String(); !strings.Contains(s, "role=Viewers") {
		t.Errorf("a role that does not exist is not reported: %s", s)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err != nil || !strings.Contains(out.String(), "shutting down") {
			t.Errorf("stopped: %v: %s", err, out.String())
		}
	case <-time.After(30 * time.Second):
		t.Error("did not stop")
	}
}

// While the files cannot be read to the end, as on a network share whose
// server is gone, the last certificate stays in use for everybody.
func TestCertificateFilesHang(t *testing.T) {
	defer func(d time.Duration) { certificateEvery = d }(certificateEvery)
	certificateEvery = 0
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writePair(t, cert, key, 1)
	get, err := certificateFiles(cert, key, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	// Nobody writes to it, so that opening it does not come to an end.
	if err := errors.Join(os.Remove(cert), syscall.Mkfifo(cert, 0o600)); err != nil {
		t.Fatal(err)
	}
	served := make(chan int64, 5)
	for range cap(served) {
		go func() {
			c, _ := get(nil)
			served <- c.Leaf.SerialNumber.Int64()
		}()
	}
	for range cap(served) {
		select {
		case n := <-served:
			if n != 1 {
				t.Errorf("certificate %d", n)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("a connection waits")
		}
	}
	// It answers again.
	w, err := os.OpenFile(cert, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	writePair(t, cert, key, 2)
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		if c, _ := get(nil); c.Leaf.SerialNumber.Int64() == 2 {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatal("the new certificate is not used")
		}
	}
}
