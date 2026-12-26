package web

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

func (e *env) addAudit(at time.Time, actor, action, target, details string) {
	e.t.Helper()
	if err := e.svc.Store.AddAudit(context.Background(), &store.AuditEntry{At: at.UnixNano(), Actor: actor, Action: action, Target: target, Details: details, IP: "192.0.2.7"}); err != nil {
		e.t.Fatal(err)
	}
}

// Every action the program records is found by one of the page's topics.
func TestAuditTopicsCoverActions(t *testing.T) {
	call := regexp.MustCompile(`(?:\.audit|\.auditAll|\.auditSecret|\.auditFailure|\.auditAccountFailure|\.Audit|\.AuditErr|auditEntry)\((?:[^"\n]*?, )?"([a-z0-9._]+)"|Action: *"([a-z0-9._]+)"`)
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
				if len(m[1]) == 0 {
					m[1] = m[2]
				}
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
		{"from=2026-03-02&to=2026-03-02&from_tz=-120&to_tz=-120", "two"},
		{"from=2026-03-03&to=2026-03-03&from_tz=-120&to_tz=-120", "four three"},
		// The clocks change in between: each day has its own offset.
		{"from=2026-03-02&to=2026-03-02&from_tz=-120&to_tz=0", "three two"},
		{"from=2026-03-03&to=2026-03-03&from_tz=60&to_tz=-900", "four"},
		{"q=zoe&from=x&to=9999-99-99&from_tz=99999&to_tz=x", "four three two one"},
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
	body := admin.get("/audit?q=zoe&topic=clients&from=2026-03-01&from_tz=-60&to_tz=-120").Body
	if want := `href="/audit?from=2026-03-01&amp;from_tz=-60&amp;q=zoe&amp;topic=clients&amp;page=2"`; !strings.Contains(body, want) {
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
	if rows[0][0] != "time" || last[0] != "2026-03-01T12:00:00.123456789Z" || last[1] != "'=cmd|'/c calc'!A0" || last[4] != "a,\"b\"\nc" || last[5] != " \t'+1" || last[6] != "192.0.2.7" {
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

// An export ends with the session it was asked for with, and a part of one
// does not pass for the whole, whatever the protocol.
func TestAuditExportBrokenOff(t *testing.T) {
	e := newEnv(t)
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	// More than fits in the buffers of a connection that is not read.
	for i := range 4 * auditExportPage {
		e.addAudit(at.Add(time.Duration(i)*time.Second), "zoe", "client.updated", "t", strings.Repeat("x", 3900))
	}
	signOut := func() {
		if err := e.svc.Store.DeleteUserSessions(context.Background(), e.users["admin"].ID, ""); err != nil {
			t.Fatal(err)
		}
	}
	broken := false
	repair := func() {
		if broken {
			broken = false
			storetest.Exec(t, e.svc.Store, "ALTER TABLE away RENAME TO group_members")
		}
	}
	defer repair() // other tests can use the same database
	breakDatabase := func() {
		storetest.Exec(t, e.svc.Store, "ALTER TABLE group_members RENAME TO away")
		broken = true
	}
	for i, end := range []func(){signOut, signOut, breakDatabase} {
		proto := []string{"HTTP/1.0", "HTTP/1.1", "HTTP/1.1"}[i]
		admin := e.login("admin")
		body := url.Values{"format": {"csv"}, "csrf_token": {admin.csrf()}}.Encode()
		u, _ := url.Parse(e.ts.URL)
		var cookies []string
		for _, c := range admin.c.Jar.Cookies(u) {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
		conn, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.(*net.TCPConn).SetReadBuffer(64 << 10)
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(conn, "POST /audit/export %s\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
			proto, u.Host, e.ts.URL, strings.Join(cookies, "; "), len(body), body)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", proto, res.StatusCode)
		}
		end()
		if n, err := io.Copy(io.Discard, res.Body); err == nil {
			t.Errorf("%d, %s: %d bytes that end as if they were all", i, proto, n)
		}
		conn.Close()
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
		"": "", "bob": "bob", "a=1": "a=1", "=1": "'=1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "\t=1": "\t'=1", "\r\n=1": "\r\n'=1",
		"\u00a0=1": "\u00a0'=1", "＝1": "'＝1", "'=1": "'=1", "\x00=1": "\x00'=1",
		// A cell that begins within the value, where semicolons separate them.
		"x;=1;y": "x;'=1;y", "x; =1": "x; '=1", `x;"=1`: `x;"'=1`, "x\n+1": "x\n'+1", "x\r@y": "x\r'@y", "x\t-1": "x\t'-1", ";;=1": ";;'=1",
		"x; a=1; -> b": "x; a=1; '-> b", "a, =1": "a, =1", "a \"=1\"": "a \"=1\"",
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
	link, err := e.svc.CreateOneTimeLink(context.Background(), c, false, e.users["admin"], "")
	if err != nil {
		t.Fatal(err)
	}
	token := link.Token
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

// The entries say who joins and leaves a group, its name before, and what a
// new account and a new client have.
func TestAuditWhoAndWhat(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	ann, olga := e.user("ann", rbac.RoleUser), e.user("olga", rbac.RoleOperator)
	post := func(b *browser, path string, form url.Values) {
		t.Helper()
		if r := b.post(path, form); r.StatusCode != http.StatusSeeOther && r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", path, r.StatusCode, r.Body)
		}
	}
	says := func(action string, want ...string) {
		t.Helper()
		got := lastAudit(t, e, action).Details
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not say %q", action, got, w)
			}
		}
	}
	post(a, "/groups", url.Values{"name": {"staff"}, "members": {ann.ID}})
	says("group.created", "members=[ann]")
	g, err := e.svc.Store.GetGroupByName(t.Context(), "staff")
	if err != nil {
		t.Fatal(err)
	}
	p := "/groups/" + g.ID
	post(a, p, url.Values{"name": {"staff"}, "members": {olga.ID}, "shown": {a.shown(p)}})
	says("group.updated", "members=1", "members added=[olga]", "members removed=[ann]")
	post(a, p, url.Values{"name": {"sales"}, "members": {olga.ID}, "shown": {a.shown(p)}})
	says("group.updated", "name: staff -> sales")
	if d := lastAudit(t, e, "group.updated").Details; strings.Contains(d, "added") {
		t.Errorf("a new name: %q", d)
	}
	post(a, "/users", url.Values{"username": {"zoe"}, "password": {testPassword}, "role": {"user"}, "groups": {g.ID}})
	says("user.created", "role=user", "groups=[sales]")

	b := e.login("olga")
	post(b, "/clients", url.Values{"name": {"box"}, "group_id": {g.ID}, "owner_id": {olga.ID}, "enabled": {"on"}, "key_mode": {"generate"},
		"routed_ips": {"192.168.1.0/24"}, "notes": {"for nobody"}})
	says("client.created", "owner=olga", "group=sales", "RoutedIPs=[192.168.1.0/24]", "Addresses=[")
	if d := lastAudit(t, e, "client.created").Details; strings.Contains(d, "nobody") || strings.Contains(d, "Enabled") || strings.Contains(d, "Name") {
		t.Errorf("a new client: %q", d)
	}
	post(a, "/groups/"+e.group("other").ID+"/delete", nil)
	says("group.deleted", "members=[]")
	c, err := e.svc.Store.ListClients(t.Context(), store.ClientScope{All: true})
	if err != nil || len(c) != 1 {
		t.Fatal(c, err)
	}
	if r := a.saveClient(c[0].ID, url.Values{"name": {"box"}, "group_id": {g.ID}, "owner_id": {ann.ID}, "enabled": {"on"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode, r.Body)
	}
	says("client.updated", "OwnerID: olga -> ann")
	if d := lastAudit(t, e, "client.updated").Details; strings.Contains(d, "GroupID") {
		t.Errorf("another owner: %q", d)
	}
}
