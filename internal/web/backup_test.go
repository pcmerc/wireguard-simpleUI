package web

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const backupPass = "a long backup passphrase"

func backupForm(pass string) url.Values {
	return url.Values{"passphrase": {pass}, "passphrase_confirm": {pass}, "password": {testPassword}}
}

func backupAudits(t *testing.T, e *env) []string {
	t.Helper()
	entries, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Query: "backup."}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range entries {
		out = append(out, a.Action)
	}
	return out
}

func TestBackupDownload(t *testing.T) {
	e := newEnv(t)
	e.client("laptop", "", "")
	admin := e.login("admin")

	page := admin.get("/backup")
	if page.StatusCode != http.StatusOK || !strings.Contains(page.Body, `name="passphrase_confirm"`) || !strings.Contains(page.Body, `name="password"`) {
		t.Fatalf("page: %d", page.StatusCode)
	}
	if !strings.Contains(page.Body, `href="/backup"`) {
		t.Fatal("no navigation link")
	}

	r := admin.post("/backup", backupForm(backupPass))
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download: %d %s\n%s", r.StatusCode, r.Header.Get("Content-Type"), r.Body)
	}
	cd := r.Header.Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="wireguard-simpleui-backup-`) || !strings.HasSuffix(cd, `.wgsbk"`) {
		t.Fatalf("Content-Disposition: %s", cd)
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control: %s", r.Header.Get("Cache-Control"))
	}
	c, err := backup.Decrypt(strings.NewReader(r.Body), backupPass)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.MasterKey, e.svc.Master) || len(c.Tables["clients"]) != 1 || len(c.Tables["app_users"]) != 1 {
		t.Fatalf("contents: %d clients", len(c.Tables["clients"]))
	}
	if _, ok := c.Tables["sessions"]; ok {
		t.Fatal("sessions in a backup")
	}
	if got := backupAudits(t, e); len(got) != 1 || got[0] != "backup.downloaded" {
		t.Fatalf("audit: %v", got)
	}
}

func TestBackupDownloadChecks(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	refused := func(name string, form url.Values, status int) {
		t.Helper()
		r := admin.post("/backup", form)
		if r.StatusCode != status || r.Header.Get("Content-Type") == "application/octet-stream" {
			t.Fatalf("%s: %d %s", name, r.StatusCode, r.Header.Get("Content-Type"))
		}
	}
	refused("short passphrase", backupForm("short"), http.StatusUnprocessableEntity)
	long := backupForm(strings.Repeat("a", backup.MaxPassphrase+1))
	refused("long passphrase", long, http.StatusUnprocessableEntity)
	f := backupForm(backupPass)
	f.Set("passphrase_confirm", backupPass+"!")
	refused("mismatch", f, http.StatusUnprocessableEntity)
	f = backupForm(backupPass)
	f.Del("password")
	refused("no re-authentication", f, http.StatusUnprocessableEntity)
	f.Set("password", "Wrong-Passw0rd-123")
	refused("wrong password", f, http.StatusUnprocessableEntity)
	f = backupForm(backupPass)
	f.Set("csrf_token", "forged")
	r := admin.post("/backup", f)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("without CSRF token: %d", r.StatusCode)
	}
	if got := backupAudits(t, e); len(got) != 2 || got[0] != "backup.download_failed" {
		t.Fatalf("audit: %v", got)
	}
	// GET never sends a backup.
	if r := admin.get("/backup?passphrase=" + url.QueryEscape(backupPass)); r.Header.Get("Content-Type") == "application/octet-stream" {
		t.Fatal("backup over GET")
	}
}

func TestBackupDownloadRateLimit(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	for i := range backupsPerHour {
		if r := admin.post("/backup", backupForm(backupPass)); r.StatusCode != http.StatusOK {
			t.Fatalf("download %d: %d", i+1, r.StatusCode)
		}
	}
	if r := admin.post("/backup", backupForm(backupPass)); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", r.StatusCode)
	}
}

// Only administrators may download backups or see the page.
func TestBackupAdminOnly(t *testing.T) {
	e := newEnv(t)
	e.group("staff")
	for _, role := range []string{rbac.RoleOperator, rbac.RoleViewer, rbac.RoleUser} {
		e.user(role+"1", role, "staff")
		b := e.login(role + "1")
		if r := b.get("/backup"); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s GET: %d", role, r.StatusCode)
		}
		if r := b.post("/backup", backupForm(backupPass)); r.StatusCode != http.StatusForbidden || r.Header.Get("Content-Type") == "application/octet-stream" {
			t.Errorf("%s POST: %d", role, r.StatusCode)
		}
		if r := b.get("/"); strings.Contains(r.Body, `href="/backup"`) {
			t.Errorf("%s sees the navigation link", role)
		}
	}
	if r := e.anon().post("/backup", backupForm(backupPass)); r.Header.Get("Content-Type") == "application/octet-stream" {
		t.Fatal("anonymous download")
	}
}

// An administrator signed in through SSO only, without password or second
// factor, needs a recent sign-in.
func TestBackupSSOOnlyAdminNeedsRecentSignIn(t *testing.T) {
	e := newEnv(t)
	e.user("sso-admin", rbac.RoleAdmin)
	b := e.login("sso-admin")
	u := e.users["sso-admin"]
	u.PasswordHash = ""
	if err := e.svc.Store.UpdateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	e.later()
	form := url.Values{"passphrase": {backupPass}, "passphrase_confirm": {backupPass}}
	r := b.post("/backup", form)
	if !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("download without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestBackupScheduledStatus(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	if r := admin.get("/backup"); !strings.Contains(r.Body, "WGSUI_BACKUP_PASSPHRASE_FILE") {
		t.Fatal("no hint for turning scheduled backups on")
	}
	e.svc.Cfg.Backup.Passphrase = backupPass
	e.svc.Cfg.Backup.Dir = t.TempDir()
	r := admin.get("/backup")
	if !strings.Contains(r.Body, e.svc.Cfg.Backup.Dir) || !strings.Contains(r.Body, "24h") || strings.Contains(r.Body, "24h0m") {
		t.Fatalf("status not shown:\n%s", r.Body)
	}
	if strings.Contains(r.Body, backupPass) {
		t.Fatal("passphrase shown on the page")
	}
}

func TestShortDuration(t *testing.T) {
	for _, s := range []string{"24h", "1h", "1h30m", "12h30m", "10h", "20m", "1h0m30s"} {
		d, err := time.ParseDuration(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := shortDuration(d); got != s {
			t.Errorf("%s: %s", s, got)
		}
	}
}
