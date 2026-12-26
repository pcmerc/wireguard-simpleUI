package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

func (e *env) clientsByName(t *testing.T) map[string]*store.Client {
	t.Helper()
	clients, err := e.svc.Store.ListClients(context.Background(), store.ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*store.Client{}
	for _, c := range clients {
		out[c.Name] = c
	}
	return out
}

func TestClientImportNeedsAdminAndRecentSignIn(t *testing.T) {
	e := newEnv(t)
	e.group("Engineering")
	e.user("olga", rbac.RoleOperator, "Engineering")
	e.user("uma", rbac.RoleUser)
	e.user("vic", rbac.RoleViewer, "Engineering")
	form := url.Values{"csv": {"name,group\nmallory,Engineering\n"}}
	for _, name := range []string{"olga", "uma", "vic"} {
		b := e.login(name)
		if r := b.get("/clients/import"); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s GET: %d", name, r.StatusCode)
		}
		if r := b.post("/clients/import", form); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s POST: %d", name, r.StatusCode)
		}
		if r := b.get("/clients"); strings.Contains(r.Body, `href="/clients/import"`) {
			t.Errorf("%s sees the import button", name)
		}
	}

	admin := e.login("admin")
	if r := admin.get("/clients"); !strings.Contains(r.Body, `href="/clients/import"`) {
		t.Error("admin does not see the import button")
	}
	// Without the CSRF token, nothing happens.
	if r := admin.postMultipart("/clients/import", map[string]string{"csrf_token": "", "csv": "name\nmallory\n"}, "", nil); r.StatusCode != http.StatusForbidden {
		t.Errorf("POST without CSRF token: %d", r.StatusCode)
	}
	e.later()
	if r := admin.get("/clients/import"); !strings.HasPrefix(r.Header.Get("Location"), "/reauth?next=%2Fclients%2Fimport") {
		t.Errorf("GET without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := admin.post("/clients/import", url.Values{"csv": {"name\nmallory\n"}}); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Errorf("POST without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if n := len(e.clientsByName(t)); n != 0 {
		t.Fatalf("%d clients created", n)
	}
}

func TestClientImportRejectsInvalidRowsAndCreatesNothing(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	e.group("Engineering")
	e.user("alice", rbac.RoleUser)
	e.client("existing", "", "")
	admin := e.login("admin")

	csv := strings.Join([]string{
		"name,owner,email,group,expires",
		"laptop,alice,a@example.com,Engineering,2099-01-31", // valid
		"Laptop,,b@example.com,,",                           // same name as line 2
		"existing,,c@example.com,,",                         // name in use
		"phone,nobody,d@example.com,,",                      // unknown owner
		"tablet,,e@example.com,Nope,",                       // unknown group
		"kiosk,,not-an-address,,",                           // bad email
		"printer,,,,",                                       // links need an email
		"tv,,f@example.com,,31/01/2099",                     // bad date
		"watch,,g@example.com,,2020-01-01",                  // past
		",,h@example.com,,",                                 // no name
	}, "\n")
	r := admin.post("/clients/import", url.Values{"client_link": {"on"}, "csv": {csv}})
	if r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", r.StatusCode)
	}
	for _, want := range []string{
		"Line 3: the client name is also on line 2",
		"Line 4: a client named existing already exists",
		"Line 5: unknown user &#34;nobody&#34;",
		"Line 6: unknown group &#34;Nope&#34;",
		"Line 7: the email address is invalid",
		"Line 8: an email address is required for emailed links",
		"Line 9: the expiry &#34;31/01/2099&#34; is not a date",
		"Line 10: the expiry &#34;2020-01-01&#34; is in the past",
		"Line 11: the client name is invalid",
	} {
		if !strings.Contains(r.Body, want) {
			t.Errorf("missing error %q", want)
		}
	}
	if n := len(e.clientsByName(t)); n != 1 {
		t.Fatalf("clients created despite errors: %d", n)
	}
	// The pasted CSV is kept for correction.
	if !strings.Contains(r.Body, "printer,,,,") {
		t.Error("pasted CSV not kept")
	}

	// Keys, addresses and other network settings can't be imported.
	for name, form := range map[string]url.Values{
		"private key column": {"csv": {"name,private_key\nx,aGVsbG8=\n"}},
		"public key column":  {"csv": {"name,public_key\nx,aGVsbG8=\n"}},
		"address column":     {"csv": {"name,addresses\nx,10.8.0.9/32\n"}},
		"no name column":     {"csv": {"owner\nalice\n"}},
		"duplicate column":   {"csv": {"name,name\nx,y\n"}},
		"empty":              {"csv": {"name\n"}},
	} {
		if r := admin.post("/clients/import", form); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d", name, r.StatusCode)
		}
	}
	if n := len(e.clientsByName(t)); n != 1 {
		t.Fatalf("clients created: %d", n)
	}
}

// Dates mean the time that the clock of the sender's browser will show then,
// also after the next change to or from daylight saving time.
func TestImportDaylightSaving(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	for i, tc := range []struct{ zone, date, want string }{
		{"Europe/Berlin", "2099-01-15", "2099-01-14T23:00:00Z"},
		{"Europe/Berlin", "2099-07-15", "2099-07-14T22:00:00Z"},
		{"Europe/Berlin", "2099-07-15 10:30", "2099-07-15T08:30:00Z"},
		{"", "2099-07-15", "2099-07-14T23:00:00Z"},
		{"No/Such", "2099-07-15", "2099-07-14T23:00:00Z"},
		{"../../etc/passwd", "2099-07-15", "2099-07-14T23:00:00Z"},
		{"Local", "2099-07-15", "2099-07-14T23:00:00Z"},
	} {
		if _, err := time.LoadLocation("Europe/Berlin"); err != nil {
			t.Skip(err)
		}
		name := fmt.Sprint("c", i)
		r := admin.postMultipart("/clients/import", map[string]string{"tz_offset": "-60", "tz_name": tc.zone}, "clients.csv", []byte("name,expires\n"+name+","+tc.date+"\n"))
		c := e.clientsByName(t)[name]
		if c == nil {
			t.Fatalf("%d %s", r.StatusCode, r.Body)
		}
		if got := time.Unix(c.ExpiresAt, 0).UTC().Format(time.RFC3339); got != tc.want {
			t.Errorf("%q %q: %s, want %s", tc.zone, tc.date, got, tc.want)
		}
	}
	// On the form the browser says it for the date that is entered.
	if body := admin.get("/clients/new").Body; !strings.Contains(body, `name="tz_offset" value="0" data-tz-offset="expires_at"`) {
		t.Error("the form of a client does not name the date")
	}
}

func TestClientImportCreatesClients(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	eng := e.group("Engineering")
	alice := e.user("alice", rbac.RoleUser)
	admin := e.login("admin")

	// A spreadsheet export: BOM, semicolons, CRLF, columns in any order.
	// The browser is two hours behind UTC (getTimezoneOffset = 120).
	file := "\ufeffEmail;Name;Owner;Group;Notes;Expires\r\n" +
		"alice@example.com;alice-laptop;ALICE;engineering;Issued 2026;2099-01-31\r\n" +
		"desk@example.com;lobby-kiosk;;;;2099-02-01 08:30\r\n"
	r := admin.postMultipart("/clients/import", map[string]string{"client_link": "on", "tz_offset": "120"}, "clients.csv", []byte(file))
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Created 2 of 2 clients.") {
		t.Fatalf("import: %d\n%s", r.StatusCode, r.Body)
	}

	got := e.clientsByName(t)
	laptop, kiosk := got["alice-laptop"], got["lobby-kiosk"]
	if laptop == nil || kiosk == nil {
		t.Fatalf("clients: %v", got)
	}
	if laptop.OwnerID != alice.ID || laptop.GroupID != eng.ID || laptop.Notes != "Issued 2026" || laptop.Email != "alice@example.com" || !laptop.Enabled {
		t.Errorf("laptop: %+v", laptop)
	}
	if want := time.Date(2099, 1, 31, 2, 0, 0, 0, time.UTC).Unix(); laptop.ExpiresAt != want {
		t.Errorf("laptop expires %d, want %d", laptop.ExpiresAt, want)
	}
	// Without an owner or group only administrators manage the client.
	if kiosk.OwnerID != "" || kiosk.GroupID != "" {
		t.Errorf("kiosk: owner %q group %q", kiosk.OwnerID, kiosk.GroupID)
	}
	if want := time.Date(2099, 2, 1, 10, 30, 0, 0, time.UTC).Unix(); kiosk.ExpiresAt != want {
		t.Errorf("kiosk expires %d, want %d", kiosk.ExpiresAt, want)
	}
	// Keys are generated on the server; the private key is sealed.
	for _, c := range []*store.Client{laptop, kiosk} {
		if !c.Managed() || c.PublicKey == "" || len(c.Addresses) == 0 {
			t.Errorf("%s: managed %t key %q addresses %v", c.Name, c.Managed(), c.PublicKey, c.Addresses)
		}
	}

	// One one-time link to each client's address, never the configuration.
	msgs := waitMail(t, rec, 2)
	noMoreMail(t, rec, 2)
	to := map[string]int{}
	for _, m := range msgs {
		to[m.To]++
		if strings.Contains(m.Body, "PrivateKey") {
			t.Fatal("configuration emailed")
		}
	}
	if to["alice@example.com"] != 1 || to["desk@example.com"] != 1 {
		t.Errorf("recipients: %v", to)
	}

	// The owner sees the client; another user does not.
	e.user("bob", rbac.RoleUser)
	if r := e.login("alice").get("/clients/" + laptop.ID); r.StatusCode != http.StatusOK {
		t.Errorf("owner: %d", r.StatusCode)
	}
	if r := e.login("bob").get("/clients/" + laptop.ID); r.StatusCode != http.StatusNotFound {
		t.Errorf("other user: %d", r.StatusCode)
	}

	// Importing the same file again creates nothing.
	if r := admin.postMultipart("/clients/import", nil, "clients.csv", []byte(file)); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("second import: %d", r.StatusCode)
	}
	if n := len(e.clientsByName(t)); n != 2 {
		t.Errorf("%d clients after the second import", n)
	}
}

// No link goes to a client that is cut off with its owner's account.
func TestClientImportDisabledOwner(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	e.user("alice", rbac.RoleUser)
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET disabled = TRUE WHERE username = 'alice'")
	admin := e.login("admin")
	r := admin.postMultipart("/clients/import", map[string]string{"client_link": "on"}, "clients.csv",
		[]byte("name,email,owner\nlaptop,alice@example.com,alice\nkiosk,desk@example.com,\n"))
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Created 2 of 2 clients.") || !strings.Contains(r.Body, "The link could not be sent.") {
		t.Fatalf("import: %d\n%s", r.StatusCode, r.Body)
	}
	if m := waitMail(t, rec, 1); m[0].To != "desk@example.com" {
		t.Errorf("sent to %s", m[0].To)
	}
	noMoreMail(t, rec, 1)
}

// An import applies its clients to the interface once, not once per client.
func TestClientImportSyncsOnce(t *testing.T) {
	e := newEnv(t)
	dev := &countingDevice{Device: e.svc.Device}
	e.svc.Device = dev
	admin := e.login("admin")
	var b strings.Builder
	b.WriteString("name\n")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, "device-%02d\n", i)
	}
	dev.syncs.Store(0)
	r := admin.post("/clients/import", url.Values{"csv": {b.String()}})
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Created 20 of 20 clients.") {
		t.Fatalf("import: %d", r.StatusCode)
	}
	if n := dev.syncs.Load(); n != 1 {
		t.Errorf("device synced %d times, want 1", n)
	}
	peers, _ := e.svc.Device.Peers(context.Background())
	if len(peers) != 20 {
		t.Errorf("%d peers on the interface, want 20", len(peers))
	}
}

// A name that no database takes is one that nobody has, on every database.
func TestClientImportImpossibleOwner(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	for _, owner := range []string{"nobody", "a\xffb", "a\x00b"} {
		r := a.postMultipart("/clients/import", nil, "clients.csv", []byte("name,owner\nphone,"+owner+"\n"))
		if r.StatusCode == http.StatusInternalServerError || !strings.Contains(r.Body, "unknown user") {
			t.Errorf("%q: %d, and the page does not say that nobody has this name", owner, r.StatusCode)
		}
	}
}

// A date that the browser takes but that cannot be meant, such as the year
// 0027 for 27, does not make a client that never expires.
func TestExpiryOfLongAgo(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	c := e.client("laptop", "", "")
	c.ExpiresAt = 1999999980
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"0027-01-15T10:00", "1969-12-31T23:59", "1970-01-01T00:00"} {
		form := url.Values{"name": {"laptop"}, "enabled": {"on"}, "expires_at": {d}, "tz_offset": {"0"}, "keepalive": {""}}
		r := admin.saveClient(c.ID, form)
		if r.StatusCode == http.StatusSeeOther || !strings.Contains(r.Body, `name="expires_at" value="2033-05-18T03:33"`) {
			t.Errorf("%s: %d, without the date there was", d, r.StatusCode)
		}
		if e.reload(c).ExpiresAt != 1999999980 {
			t.Errorf("%s: expires at %d now", d, e.reload(c).ExpiresAt)
		}
		form.Set("name", "new")
		if r := admin.post("/clients", form); r.StatusCode == http.StatusSeeOther {
			t.Errorf("%s: made", d)
		}
	}
}
