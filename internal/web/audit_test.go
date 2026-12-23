package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auditfwd"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func (e *env) addAudit(at time.Time, actor, action, target, details string) {
	e.t.Helper()
	if err := e.svc.Store.AddAudit(context.Background(), &store.AuditEntry{At: at.UnixNano(), Actor: actor, Action: action, Target: target, Details: details, IP: "192.0.2.7"}); err != nil {
		e.t.Fatal(err)
	}
}

// Every action the program records is found by one of the page's topics.
func TestAuditTopicsCoverActions(t *testing.T) {
	call := regexp.MustCompile(`(?s)(?:\.audit|\.auditSecret|\.Audit|\.AuditErr|auditEntry|Action:)\W[^\n]*?"([a-z0-9]+\.[a-z0-9_]+)"`)
	seen := 0
	for _, dir := range []string{"../web", "../core", "../cluster", "../../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range call.FindAllSubmatch(b, -1) {
				seen++
				found := 0
				for _, topic := range auditTopics {
					for _, a := range topic.Actions {
						if strings.HasPrefix(string(m[1]), a) {
							found++
						}
					}
				}
				if found != 1 {
					t.Errorf("%s: %s is in %d topics, want 1", p, m[1], found)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 50 {
		t.Errorf("only %d recorded actions were found in the source", seen)
	}
}

func TestAuditFilterPage(t *testing.T) {
	e := newEnv(t)
	day := func(d, h int) time.Time { return time.Date(2026, 3, d, h, 0, 0, 0, time.UTC) }
	e.addAudit(day(1, 12), "zoe", "client.created", "one", "")
	e.addAudit(day(2, 12), "zoe", "settings.updated", "two", "")
	e.addAudit(day(2, 23), "zoe", "client.created", "three", "")
	e.addAudit(day(3, 12), "zoe", "client.deleted", "four", "")
	admin := e.login("admin")
	targets := regexp.MustCompile(`a-target"[^>]*>(one|two|three|four)<`)
	for _, c := range []struct{ query, want string }{
		{"q=zoe", "four three two one"},
		{"q=zoe&topic=clients", "four three one"},
		{"q=zoe&topic=nonsense", "four three two one"},
		{"q=zoe&from=2026-03-02", "four three two"},
		{"q=zoe&to=2026-03-02", "three two one"},
		{"from=2026-03-02&to=2026-03-02", "three two"},
		// At UTC+2, 23:00 UTC on the 2nd is the 3rd.
		{"from=2026-03-02&to=2026-03-02&tz_offset=-120", "two"},
		{"from=2026-03-03&to=2026-03-03&tz_offset=-120", "four three"},
		{"q=zoe&from=x&to=9999-99-99&tz_offset=99999", "four three two one"},
	} {
		res := admin.get("/audit?" + c.query)
		var got []string
		for _, m := range targets.FindAllStringSubmatch(res.Body, -1) {
			got = append(got, m[1])
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %q, want %q", c.query, s, c.want)
		}
	}
	for range 60 {
		e.addAudit(day(5, 1), "zoe", "client.updated", "many", "")
	}
	body := admin.get("/audit?q=zoe&topic=clients&from=2026-03-01&tz_offset=-60").Body
	if want := `href="/audit?from=2026-03-01&amp;q=zoe&amp;topic=clients&amp;tz_offset=-60&amp;page=2"`; !strings.Contains(body, want) {
		t.Errorf("the link to the next page loses the filter; want %s", want)
	}
	if body := admin.get(`/audit?q=%22%3E%3Cscript%3E&topic=clients`).Body; strings.Contains(body, `"><script>`) {
		t.Error("the filter is not escaped")
	}
}

func TestAuditExport(t *testing.T) {
	e := newEnv(t)
	at := time.Date(2026, 3, 1, 12, 0, 0, 123456789, time.UTC)
	e.addAudit(at, "=cmd|'/c calc'!A0", "client.created", "a,\"b\"\nc", " \t+1")
	for i := range 2*auditExportPage + 1 {
		e.addAudit(at.Add(time.Duration(i+1)*time.Second), "zoe", "client.updated", "t", "d")
	}
	e.addAudit(at, "zoe", "settings.updated", "other topic", "")
	admin := e.login("admin")
	form := func(format string) url.Values {
		return url.Values{"topic": {"clients"}, "to": {"2026-03-02"}, "format": {format}}
	}

	// Only after a recent confirmation (the test's sign-in counts as one,
	// so it is made old).
	e.srv.stepUp.at = nil
	if res := admin.post("/audit/export", form("csv")); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/reauth?next=%2Faudit%3F") {
		t.Fatalf("without a recent confirmation: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if a := lastAudit(t, e, "audit.exported"); a != nil {
		t.Fatalf("recorded %+v", a)
	}
	admin.post("/reauth", url.Values{"password": {testPassword}})

	res := admin.post("/audit/export", form("csv"))
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/csv; charset=utf-8" || res.Header.Get("Cache-Control") != "no-store" ||
		!strings.HasPrefix(res.Header.Get("Content-Disposition"), `attachment; filename="wireguard-simpleui-audit-`) {
		t.Fatalf("csv: %d %v", res.StatusCode, res.Header)
	}
	rows, err := csv.NewReader(strings.NewReader(res.Body)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if want := 2*auditExportPage + 3; len(rows) != want {
		t.Fatalf("%d lines, want %d", len(rows), want)
	}
	last := rows[len(rows)-1]
	if rows[0][0] != "time" || last[0] != "2026-03-01T12:00:00.123456789Z" || last[1] != "'=cmd|'/c calc'!A0" || last[4] != "a,\"b\"\nc" || last[5] != "' \t+1" || last[6] != "192.0.2.7" {
		t.Errorf("the last line is %q", last)
	}
	if a := lastAudit(t, e, "audit.exported"); a == nil || a.Actor != "admin" || !strings.HasPrefix(a.Details, "csv, filter ") {
		t.Errorf("not recorded: %+v", a)
	}

	res = admin.post("/audit/export", form("json"))
	var list []auditfwd.Entry
	if err := json.Unmarshal([]byte(res.Body), &list); err != nil || res.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("json: %v", err)
	}
	if len(list) != 2*auditExportPage+2 || list[len(list)-1].Actor != "=cmd|'/c calc'!A0" {
		t.Errorf("json: %d entries, the last %+v", len(list), list[len(list)-1])
	}
	// Nothing selected: still a valid file.
	none := url.Values{"q": {"no such entry"}, "format": {"json"}}
	if res := admin.post("/audit/export", none); json.Unmarshal([]byte(res.Body), &list) != nil || len(list) != 0 {
		t.Errorf("json without entries: %q", res.Body)
	}
	none.Set("format", "csv")
	if res := admin.post("/audit/export", none); res.Body != "time,actor,actor_id,action,target,details,ip,id\n" {
		t.Errorf("csv without entries: %q", res.Body)
	}
	if res := admin.post("/audit/export", url.Values{"format": {"xml"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("another format: %d", res.StatusCode)
	}
}

func TestAuditExportScope(t *testing.T) {
	e := newEnv(t)
	e.group("ops")
	for name, role := range map[string]string{"op": rbac.RoleOperator, "view": rbac.RoleViewer, "bob": rbac.RoleUser} {
		e.user(name, role, "ops")
		b := e.login(name)
		if res := b.post("/audit/export", url.Values{"format": {"csv"}}); res.StatusCode != http.StatusForbidden || strings.Contains(res.Body, "login.success") {
			t.Errorf("%s: %d", role, res.StatusCode)
		}
	}
	if res := e.anon().get("/audit"); res.StatusCode == http.StatusOK {
		t.Error("the audit log is public")
	}
	if res := e.login("admin").get("/audit/export"); res.StatusCode == http.StatusOK {
		t.Error("an export answers a plain link")
	}
	admin := e.login("admin")
	limited := 0
	for range auditExportsPerHour + 3 {
		if admin.post("/audit/export", url.Values{"format": {"csv"}}).StatusCode == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Error("exports are not limited")
	}
}

func TestCSVText(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "bob": "bob", "a=1": "a=1", "=1": "'=1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "\t=1": "'\t=1", "\r\n=1": "'\r\n=1",
		"\u00a0=1": "'\u00a0=1", "＝1": "'＝1", "'=1": "'=1", "\x00=1": "'\x00=1",
	} {
		if got := csvText(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Entries go to the log server as they are stored, those written in the
// transaction of the change included, and the page says where to.
func TestAuditForwarded(t *testing.T) {
	e := newEnv(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	tg, err := config.ParseAuditTarget("udp://" + pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if e.svc.Forward, err = auditfwd.New(tg, "", e.svc.Log); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	c := e.client("laptop", "", "")
	token, _, err := e.svc.CreateOneTimeLink(context.Background(), c, e.users["admin"], "")
	if err != nil {
		t.Fatal(err)
	}
	anon := e.anon()
	anon.get("/l/" + token)
	if res := anon.post("/l/"+token+"/download", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("the link: %d", res.StatusCode)
	}
	if body := admin.get("/audit").Body; !strings.Contains(body, tg.String()) {
		t.Error("the page does not say where entries are sent")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.svc.Forward.Close(ctx)
	sent := map[string]string{}
	b := make([]byte, 65535)
	for {
		_ = pc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := pc.ReadFrom(b)
		if err != nil {
			break
		}
		_, msg, _ := strings.Cut(string(b[:n]), " audit - ")
		var en auditfwd.Entry
		if err := json.Unmarshal([]byte(msg), &en); err != nil {
			t.Fatalf("%q: %v", b[:n], err)
		}
		sent[en.ID] = en.Action
	}
	all, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, a := range all {
		if a.Action == "user.bootstrap" {
			continue // written before the forwarding was set up
		}
		if sent[a.ID] != a.Action {
			t.Errorf("%s was not forwarded", a.Action)
		}
		found[a.Action] = true
	}
	if !found["otl.used"] || !found["login.success"] {
		t.Errorf("recorded %v", found)
	}
}
