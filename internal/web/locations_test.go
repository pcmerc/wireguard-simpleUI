package web

import (
	"archive/zip"
	"bytes"
	"context"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/cluster"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// mainEnv is an environment whose server manages worker locations.
func mainEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.svc.Cfg.Cluster.Mode = config.ModeMain
	id, err := cluster.NewIdentity(true)
	if err != nil {
		t.Fatal(err)
	}
	e.svc.ClusterCert = id.Cert
	return e
}

// saveLocation posts the form of a location with the fields v, as a form that
// was opened just now sends it.
func (b *browser) saveLocation(id string, v url.Values) result {
	b.e.t.Helper()
	li, err := b.e.svc.Location(context.Background(), id)
	if err != nil {
		b.e.t.Fatal(err)
	}
	v.Set("version", li.Version())
	return b.post("/locations/"+id, v)
}

var tokenRe = regexp.MustCompile(`wgsjoin1\.[A-Za-z0-9_-]+`)

// joinLocation creates a token on the page and joins with it like a worker.
func (e *env) joinLocation(b *browser, l *store.Location) {
	e.t.Helper()
	r := b.post("/locations/"+l.ID+"/token", nil)
	tok := tokenRe.FindString(r.Body)
	if r.StatusCode != http.StatusOK || tok == "" {
		e.t.Fatalf("token: %d", r.StatusCode)
	}
	dt, err := cluster.DecodeToken(tok)
	if err != nil {
		e.t.Fatal(err)
	}
	if dt.Address != "vpn.example.com:5001" || !bytes.Equal(dt.Cert, e.svc.ClusterCert) {
		e.t.Fatalf("token for %s", dt.Address)
	}
	kp, _ := wg.GenerateKeyPair()
	worker, _ := cluster.NewIdentity(false)
	if _, err := e.svc.JoinLocation(context.Background(), core.JoinRequest{Secret: dt.Secret, Pin: worker.Pin(), PublicKey: kp.Public, Implementation: "mock", Version: "test"}, "192.0.2.1"); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) location(name string) *store.Location {
	e.t.Helper()
	ls, err := e.svc.Store.ListLocations(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, l := range ls {
		if l.Name == name {
			return l
		}
	}
	e.t.Fatalf("no location %s", name)
	return nil
}

func TestLocationsStandalone(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	for _, p := range []string{"/locations", "/locations/new", "/locations/main"} {
		if r := a.get(p); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	if r := a.post("/locations", url.Values{"name": {"x"}, "endpoint": {"x.example.com"}, "listen_port": {"51820"}}); r.StatusCode != http.StatusNotFound {
		t.Errorf("create: %d", r.StatusCode)
	}
	if r := a.get("/"); strings.Contains(r.Body, `href="/locations"`) {
		t.Error("the navigation links to locations")
	}
	// Configs, links and narrowing behave as before.
	c := e.client("laptop", "", "")
	if r := a.get("/clients/" + c.ID + "/config"); r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), `"laptop.conf"`) {
		t.Fatalf("config: %d %s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	if r := a.get("/clients/" + c.ID + "/edit"); strings.Contains(r.Body, `name="locations"`) {
		t.Error("the client form offers locations")
	}
}

func TestLocationsAccess(t *testing.T) {
	e := mainEnv(t)
	e.group("staff")
	e.user("op", rbac.RoleOperator, "staff")
	e.user("viewer", rbac.RoleViewer, "staff")
	e.user("bob", rbac.RoleUser)
	for _, name := range []string{"op", "viewer", "bob"} {
		b := e.login(name)
		for _, p := range []string{"/locations", "/locations/new", "/locations/main"} {
			if r := b.get(p); r.StatusCode != http.StatusForbidden {
				t.Errorf("%s %s: %d", name, p, r.StatusCode)
			}
		}
		if r := b.post("/locations", url.Values{"name": {"x"}}); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s create: %d", name, r.StatusCode)
		}
	}
	a := e.login("admin")
	if r := a.get("/"); !strings.Contains(r.Body, `href="/locations"`) {
		t.Error("no navigation link for admins")
	}
	if r := a.get("/locations/0123456789abcdef"); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown location: %d", r.StatusCode)
	}
	if r := a.post("/locations/main/token", nil); r.StatusCode != http.StatusNotFound {
		t.Errorf("token for the main server: %d", r.StatusCode)
	}
	if r := a.post("/locations/main/delete", nil); r.StatusCode != http.StatusNotFound {
		t.Errorf("deleting the main server: %d", r.StatusCode)
	}
}

func TestLocationsPages(t *testing.T) {
	ctx := context.Background()
	e := mainEnv(t)
	staff := e.group("staff")
	a := e.login("admin")
	form := url.Values{
		"name": {"Frankfurt"}, "endpoint": {"fra.example.com"}, "listen_port": {"51820"}, "enabled": {"on"},
		"firewall_backend": {"nftables"}, "nat": {"on"}, "groups": {staff.ID},
	}
	r := a.post("/locations", form)
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/locations/") {
		t.Fatalf("create: %d %s", r.StatusCode, r.Body)
	}
	fra := e.location("Frankfurt")
	if r := a.post("/locations", form); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "another location has this name") {
		t.Fatalf("duplicate name: %d", r.StatusCode)
	}
	bad := url.Values{"name": {"Paris"}, "endpoint": {"bad host!"}, "listen_port": {"0"}, "firewall_backend": {"pf"}}
	if r := a.post("/locations", bad); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid location: %d", r.StatusCode)
	}
	if r := a.get("/locations"); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Frankfurt") || !strings.Contains(r.Body, "vpn.example.com:5001") {
		t.Fatalf("list: %d", r.StatusCode)
	}
	if r := a.get("/locations/" + fra.ID); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "fra.example.com") {
		t.Fatalf("edit page: %d", r.StatusCode)
	}

	// A join token needs a recent sign-in, is shown once and not logged.
	if r := e.sessionWithoutProof("admin").post("/locations/"+fra.ID+"/token", nil); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("token without a recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	e.joinLocation(a, fra)
	entries, _, _ := e.svc.Store.ListAudit(ctx, store.AuditFilter{}, 100, 0)
	logged := false
	for _, en := range entries {
		if en.Action == "location.token_created" {
			logged = true
		}
		if strings.Contains(en.Details, "wgsjoin1.") {
			t.Fatal("the audit log holds a join token")
		}
	}
	if !logged {
		t.Fatal("token creation not audited")
	}
	joined, _ := e.svc.Store.GetLocation(ctx, fra.ID)
	if r := a.get("/locations/" + fra.ID); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, htmlText(joined.PublicKey)) {
		t.Fatalf("edit page of a joined location: %d", r.StatusCode)
	}
	if r := a.get("/locations"); r.StatusCode != http.StatusOK {
		t.Fatalf("list with a joined location: %d", r.StatusCode)
	}

	// Staff clients get a config per location; others only the main one.
	c := e.client("laptop", staff.ID, "")
	other := e.client("phone", "", "")
	r = a.get("/clients/" + c.ID)
	if !strings.Contains(r.Body, "fra.example.com:51820") || !strings.Contains(r.Body, "/config?location="+fra.ID) {
		t.Fatal("the client page does not list Frankfurt")
	}
	r = a.get("/clients/" + c.ID + "/config?location=" + fra.ID)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Endpoint = fra.example.com:51820") || !strings.Contains(r.Header.Get("Content-Disposition"), `"laptop-Frankf.conf"`) {
		t.Fatalf("config at Frankfurt: %d %s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	for _, q := range []string{"?location=" + fra.ID, "?location=bogus", "?location=all"} {
		if r := a.get("/clients/" + other.ID + "/config" + q); q != "?location=all" && r.StatusCode != http.StatusNotFound {
			t.Errorf("phone %s: %d", q, r.StatusCode)
		}
	}
	if r := a.get("/clients/" + other.ID + "/qr.png?location=" + fra.ID); r.StatusCode != http.StatusNotFound {
		t.Errorf("QR outside the client's locations: %d", r.StatusCode)
	}
	r = a.get("/clients/" + c.ID + "/config?location=all")
	if names := zipNames(t, r.Body); !slices.Equal(names, []string{"laptop.conf", "laptop-Frankf.conf"}) {
		t.Fatalf("zip: %v", names)
	}

	// Narrowing on the client form.
	post := func(all bool, locs ...string) result {
		v := url.Values{
			"name": {"laptop"}, "enabled": {"on"}, "group_id": {staff.ID}, "addresses": {strings.Join(c.Addresses, ", ")},
			"locations_shown": {"1"}, "locations": locs,
		}
		if all {
			v.Set("locations_all", "on")
		}
		return a.saveClient(c.ID, v)
	}
	update := func(locs ...string) result { return post(false, locs...) }
	followGroup := func() result { return post(true, store.MainLocation) }
	if r := a.get("/clients/" + c.ID + "/edit"); !strings.Contains(r.Body, `name="locations_all" checked`) {
		t.Fatal("a client that is not narrowed is not shown as following its group")
	}
	if r := update(); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("no location ticked: %d", r.StatusCode)
	}
	if r := update(store.MainLocation); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("narrowing: %d %s", r.StatusCode, r.Body)
	}
	if ids, _ := e.svc.Store.ClientLocationIDs(ctx, c.ID); !slices.Equal(ids, []string{store.MainLocation}) {
		t.Fatalf("narrowed to %v", ids)
	}
	if r := a.get("/clients/" + c.ID + "/config?location=" + fra.ID); r.StatusCode != http.StatusNotFound {
		t.Fatalf("config outside the narrowed locations: %d", r.StatusCode)
	}
	if r := update(store.MainLocation, "0123456789abcdef"); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unknown location: %d", r.StatusCode)
	}
	if r := a.get("/clients/" + c.ID + "/edit"); strings.Contains(r.Body, `name="locations_all" checked`) {
		t.Fatal("a narrowed client is shown as following its group")
	}
	// Every location ticked is a narrowing too: it does not open the
	// client to locations added later.
	if r := update(store.MainLocation, fra.ID); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("all ticked: %d", r.StatusCode)
	}
	both := []string{store.MainLocation, fra.ID}
	slices.Sort(both)
	if ids, _ := e.svc.Store.ClientLocationIDs(ctx, c.ID); !slices.Equal(ids, both) {
		t.Fatalf("all ticked stored %v", ids)
	}
	if r := followGroup(); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("all locations: %d", r.StatusCode)
	}
	if ids, _ := e.svc.Store.ClientLocationIDs(ctx, c.ID); len(ids) != 0 {
		t.Fatalf("all locations stored %v instead of following the group", ids)
	}
	// Shown again after an error, the form keeps what was sent.
	if r := post(false); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, `name="locations_all" checked`) {
		t.Fatalf("no location ticked: %d", r.StatusCode)
	}

	// A one-time link hands out every location at once.
	r = a.post("/clients/"+c.ID+"/otl", nil)
	link := regexp.MustCompile(`/l/([A-Za-z0-9_-]{43})`).FindStringSubmatch(r.Body)
	if link == nil {
		t.Fatal("no link")
	}
	anon := e.anon()
	if r := anon.get("/l/" + link[1]); !strings.Contains(r.Body, "Frankfurt") {
		t.Fatal("the link page does not name the locations")
	}
	r = anon.post("/l/"+link[1]+"/download", nil)
	if names := zipNames(t, r.Body); len(names) != 2 {
		t.Fatalf("link download: %v", names)
	}
	if r := anon.post("/l/"+link[1]+"/download", nil); r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusGone {
		t.Fatalf("second use: %d", r.StatusCode)
	}

	// Locations on the dashboard.
	if r := a.get("/"); !strings.Contains(r.Body, `href="/locations/`+fra.ID+`"`) {
		t.Error("the dashboard does not list locations")
	}

	// The main server's own settings.
	r = a.saveLocation("main", url.Values{"name": {"Zurich"}, "worker_offline_hours": {"48"}, "groups": {staff.ID}})
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("main location: %d %s", r.StatusCode, r.Body)
	}
	s, _ := e.svc.Settings(ctx)
	if s.LocationName != "Zurich" || !s.MainLocationOff || s.WorkerOfflineHours != 48 {
		t.Fatalf("main settings: %q %t %d", s.LocationName, s.MainLocationOff, s.WorkerOfflineHours)
	}
	if r := a.saveLocation("main", url.Values{"name": {"frankfurt"}, "worker_offline_hours": {"48"}, "enabled": {"on"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("main named like a worker: %d", r.StatusCode)
	}
	if r := a.saveLocation("main", url.Values{"worker_offline_hours": {"0"}, "enabled": {"on"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("offline limit 0: %d", r.StatusCode)
	}

	// A location is not deleted while a client is narrowed to it alone.
	if r := update(fra.ID); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("narrowing to Frankfurt: %d", r.StatusCode)
	}
	if r := a.post("/locations/"+fra.ID+"/delete", nil); r.StatusCode != http.StatusConflict ||
		!strings.Contains(r.Body, "Change their locations first: laptop") {
		t.Fatalf("delete with a narrowed client: %d", r.StatusCode)
	}
	if r := followGroup(); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("all locations: %d", r.StatusCode)
	}

	// Deleting a location.
	if r := a.post("/locations/"+fra.ID+"/delete", nil); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %d", r.StatusCode)
	}
	if _, err := e.svc.Store.GetLocation(ctx, fra.ID); err == nil {
		t.Fatal("location not deleted")
	}
	if r := a.get("/clients/" + c.ID); !strings.Contains(r.Body, "cannot use any location") {
		t.Fatal("the client page does not say the client has no location")
	}

	// A group whose clients may use no location is not deleted: as clients
	// without a group they could use the main server.
	if err := e.svc.Store.SetLocationGroups(ctx, store.MainLocation, []string{""}); err != nil {
		t.Fatal(err)
	}
	if r := a.post("/groups/"+staff.ID+"/delete", nil); r.StatusCode != http.StatusConflict ||
		!strings.Contains(r.Body, "Move them to another group first: laptop") {
		t.Fatalf("delete a group without locations: %d", r.StatusCode)
	}
	if _, err := e.svc.Store.GetGroup(ctx, staff.ID); err != nil {
		t.Fatalf("group deleted: %v", err)
	}
	if err := e.svc.Store.SetLocationGroups(ctx, store.MainLocation, []string{"", staff.ID}); err != nil {
		t.Fatal(err)
	}
	if r := a.post("/groups/"+staff.ID+"/delete", nil); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete group: %d", r.StatusCode)
	}
}

func zipNames(t *testing.T, body string) []string {
	t.Helper()
	zr, err := zip.NewReader(strings.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	var out []string
	for _, f := range zr.File {
		out = append(out, f.Name)
	}
	return out
}

// htmlText returns s as html/template writes it in text, where "+" (common
// in base64 keys) becomes "&#43;".
func htmlText(s string) string {
	return strings.ReplaceAll(template.HTMLEscapeString(s), "+", "&#43;")
}

var checkedLocationRe = regexp.MustCompile(`name="locations" value="([^"]+)" checked`)

// Saving the form of a narrowed client unchanged keeps it narrowed, also
// when the form ticks every location because the others were deleted: a
// location added to its group later is not open to it.
func TestUnchangedSaveKeepsNarrowing(t *testing.T) {
	ctx := context.Background()
	e := mainEnv(t)
	staff := e.group("staff")
	mk := func(name string) *store.Location {
		l := &store.Location{Name: name, Enabled: true, Settings: "{}"}
		if err := e.svc.Store.CreateLocation(ctx, l); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.Store.SetLocationGroups(ctx, l.ID, []string{staff.ID}); err != nil {
			t.Fatal(err)
		}
		return l
	}
	a, b := mk("A"), mk("B")
	c := e.client("laptop", staff.ID, "")
	narrowed := []string{store.MainLocation, a.ID}
	slices.Sort(narrowed)
	if err := e.svc.Store.SetClientLocations(ctx, c.ID, narrowed); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.DeleteLocation(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	adm := e.login("admin")
	page := adm.get("/clients/" + c.ID + "/edit")
	v := url.Values{
		"name": {"laptop"}, "notes": {"new laptop"}, "enabled": {"on"}, "group_id": {staff.ID},
		"addresses": {strings.Join(c.Addresses, ", ")}, "locations_shown": {"1"},
	}
	for _, m := range checkedLocationRe.FindAllStringSubmatch(page.Body, -1) {
		v.Add("locations", m[1])
	}
	if len(v["locations"]) != 2 {
		t.Fatalf("the form ticks %v", v["locations"])
	}
	if strings.Contains(page.Body, `name="locations_all" checked`) {
		t.Fatal("the narrowed client is shown as following its group")
	}
	v.Set("version", versionRe.FindStringSubmatch(page.Body)[1])
	if r := adm.post("/clients/"+c.ID, v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", r.StatusCode)
	}
	if ids, _ := e.svc.Store.ClientLocationIDs(ctx, c.ID); !slices.Equal(ids, narrowed) {
		t.Fatalf("narrowed to %v after an unchanged save", ids)
	}
	later := mk("C")
	got := e.reload(c)
	locs, err := e.svc.ClientLocations(ctx, got)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range locs {
		if l.ID == later.ID {
			t.Fatal("a location added later is open to the narrowed client")
		}
	}
}

// A form opened before an administrator restricted the client cannot undo
// the restriction: its save is refused until the form is opened again.
func TestStaleFormRefused(t *testing.T) {
	ctx := context.Background()
	e := mainEnv(t)
	staff := e.group("staff")
	a := &store.Location{Name: "A", Enabled: true, Settings: "{}"}
	if err := e.svc.Store.CreateLocation(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetLocationGroups(ctx, a.ID, []string{staff.ID}); err != nil {
		t.Fatal(err)
	}
	c := e.client("laptop", staff.ID, "")
	adm := e.login("admin")
	page := adm.get("/clients/" + c.ID + "/edit")
	m := versionRe.FindStringSubmatch(page.Body)
	if m == nil {
		t.Fatal("the edit form has no version")
	}
	form := url.Values{
		"name": {"laptop"}, "notes": {"a note"}, "enabled": {"on"}, "group_id": {staff.ID},
		"addresses": {strings.Join(c.Addresses, ", ")}, "locations_shown": {"1"}, "locations_all": {"on"},
		"version": {m[1]},
	}

	// Meanwhile: filter on, narrowed to the main location, disabled.
	cur := e.reload(c)
	cur.FilterEnabled, cur.FilterRules = true, []string{"10.0.0.1/32 tcp 443"}
	if err := e.save(cur); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetClientLocations(ctx, c.ID, []string{store.MainLocation}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetClientsEnabled(ctx, []*store.Client{e.reload(c)}, false, nil); err != nil {
		t.Fatal(err)
	}
	restricted := func() {
		t.Helper()
		got := e.reload(c)
		ids, _ := e.svc.Store.ClientLocationIDs(ctx, c.ID)
		if got.Enabled || !got.FilterEnabled || got.Notes != "" || !slices.Equal(ids, []string{store.MainLocation}) {
			t.Fatalf("the restriction was undone: enabled %t, filter %t, notes %q, narrowed to %v", got.Enabled, got.FilterEnabled, got.Notes, ids)
		}
	}
	for range 2 { // sent again as it was shown after the refusal
		r := adm.post("/clients/"+c.ID, form)
		if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "changed while you were editing") {
			t.Fatalf("stale save: %d", r.StatusCode)
		}
		restricted()
		if got := versionRe.FindStringSubmatch(r.Body); got == nil || got[1] != m[1] {
			t.Fatal("the refused form does not keep the version it was sent with")
		}
	}
	form.Del("version")
	if r := adm.post("/clients/"+c.ID, form); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("save without a version: %d", r.StatusCode)
	}
	restricted()

	// Opened again, it shows and saves the current state.
	form.Set("filter_enabled", "on")
	form.Set("filter_rules", "10.0.0.1/32 tcp 443")
	form.Del("enabled")
	form.Del("locations_all")
	form["locations"] = []string{store.MainLocation}
	if r := adm.saveClient(c.ID, form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save of a fresh form: %d", r.StatusCode)
	}
	if got := e.reload(c); got.Notes != "a note" || got.Enabled || !got.FilterEnabled {
		t.Fatalf("after the fresh save: notes %q enabled %t filter %t", got.Notes, got.Enabled, got.FilterEnabled)
	}
}

// Changes of a location need a recent sign-in, as those of the settings of
// the server do, and the audit log tells what was changed.
func TestLocationChanges(t *testing.T) {
	e := mainEnv(t)
	staff, guests := e.group("staff"), e.group("guests")
	a, old := e.login("admin"), e.sessionWithoutProof("admin")
	form := func(dns string, groups ...string) url.Values {
		return url.Values{"name": {"Frankfurt"}, "endpoint": {"fra.example.com"}, "listen_port": {"51820"}, "enabled": {"on"},
			"firewall_backend": {"nftables"}, "nat": {"on"}, "client_isolation": {"on"}, "dns": {dns}, "groups": groups}
	}
	refused := func(path, next string, v url.Values) {
		t.Helper()
		want := "/reauth?next=" + url.QueryEscape(next)
		if r := old.post(path, v); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), want) {
			t.Errorf("%s: %d %s, want %s", path, r.StatusCode, r.Header.Get("Location"), want)
		}
	}
	refused("/locations", "/locations/new", form("10.0.0.1", staff.ID))
	// The form asks for it before it is filled in.
	if r := old.get("/locations/new"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/reauth?") {
		t.Errorf("the form of a new location: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if ls, err := e.svc.Store.ListLocations(context.Background()); err != nil || slices.ContainsFunc(ls, func(l *store.Location) bool { return l.Name == "Frankfurt" }) {
		t.Fatalf("created without a recent sign-in: %v", err)
	}
	if r := a.post("/locations", form("10.0.0.1", staff.ID)); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	fra := e.location("Frankfurt")
	path := "/locations/" + fra.ID
	refused(path, path, form("203.0.113.66", staff.ID))
	refused(path+"/delete", path, nil)
	if got := e.location("Frankfurt"); !strings.Contains(got.Settings, "10.0.0.1") {
		t.Errorf("changed without a recent sign-in: %s", got.Settings)
	}
	v := form("10.0.0.2", staff.ID, guests.ID)
	v.Del("client_isolation")
	if r := a.saveLocation(fra.ID, v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", r.StatusCode, r.Body)
	}
	if r := a.post(path+"/delete", nil); r.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", r.StatusCode)
	}
	all, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{}, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	for action, want := range map[string][]string{
		"location.created": {"fra.example.com", "10.0.0.1", "staff", "client_isolation"},
		"location.updated": {"[10.0.0.1] -> [10.0.0.2]", "guests", "client_isolation: true -> false"},
	} {
		i := slices.IndexFunc(all, func(a *store.AuditEntry) bool { return a.Action == action })
		if i < 0 {
			t.Errorf("no %s", action)
			continue
		}
		for _, w := range want {
			if !strings.Contains(all[i].Details, w) {
				t.Errorf("%s: %q does not have %q", action, all[i].Details, w)
			}
		}
	}
}

// The form of a location writes all its fields, so one that is older than a
// change of somebody else saves nothing.
func TestLocationFormOld(t *testing.T) {
	e := mainEnv(t)
	a := e.login("admin")
	staff, guests := e.group("staff"), e.group("guests")
	worker := func(name string, groups ...string) url.Values {
		return url.Values{"name": {name}, "enabled": {"on"}, "endpoint": {"b.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"auto"}, "groups": groups}
	}
	own := func(name, hours string, groups ...string) url.Values {
		return url.Values{"name": {name}, "enabled": {"on"}, "worker_offline_hours": {hours}, "groups": groups}
	}
	a.post("/locations", worker("berlin", staff.ID, guests.ID))
	l := e.location("berlin")
	versionRe := regexp.MustCompile(`name="version" value="([0-9a-f]+)"`)
	for _, c := range []struct {
		id             string
		change, opened url.Values
	}{
		{l.ID, worker("berlin", staff.ID), worker("berlin 1", staff.ID, guests.ID)}, // the groups
		{l.ID, worker("hamburg", staff.ID), worker("berlin", staff.ID)},             // the location itself
		{"main", own("Zurich", "24", staff.ID, ""), own("Bern", "24", staff.ID, guests.ID, "")},
		{"main", own("Zurich", "48", staff.ID, ""), own("Bern", "24", staff.ID, "")}, // a setting
	} {
		path := "/locations/" + c.id
		m := versionRe.FindStringSubmatch(a.get(path).Body)
		if m == nil {
			t.Fatalf("%s: the form has no version", path)
		}
		if r := a.saveLocation(c.id, c.change); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
		li, err := e.svc.Location(context.Background(), c.id)
		if err != nil {
			t.Fatal(err)
		}
		c.opened.Set("version", m[1])
		if r := a.post(path, c.opened); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, htmlText(e.srv.i18n.T("en", "location.err_changed"))) {
			t.Errorf("%s: an old form was answered with %d", path, r.StatusCode)
		}
		if now, err := e.svc.Location(context.Background(), c.id); err != nil || now.Version() != li.Version() || now.Name != li.Name {
			t.Errorf("%s: the old form changed it: %+v %v", path, now, err)
		}
	}
}

// Without distributed mode, a client that may not use this server gets no
// configuration of it, and the pages say why.
func TestLocationsWithoutMain(t *testing.T) {
	e := mainEnv(t)
	ctx := context.Background()
	a := e.login("admin")
	staff := e.group("staff")
	c := e.client("laptop", staff.ID, "")
	free := e.client("desktop", "", "")
	msg, onPage := htmlText(e.srv.i18n.T("en", "dashboard.not_distributed")), htmlText(e.srv.i18n.T("en", "client.not_here"))
	e.svc.Cfg.Cluster.Mode = ""
	if a.get("/clients/"+c.ID+"/config").StatusCode != http.StatusOK || strings.Contains(a.get("/").Body, msg) || strings.Contains(a.get("/clients/"+c.ID).Body, onPage) {
		t.Fatal("a server that never had locations is taken for one that had")
	}
	e.svc.Cfg.Cluster.Mode = config.ModeMain
	if r := a.saveLocation("main", url.Values{"enabled": {"on"}, "worker_offline_hours": {"24"}, "groups": {""}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if strings.Contains(a.get("/").Body, msg) || strings.Contains(a.get("/clients/"+c.ID).Body, onPage) {
		t.Error("a main server says that it is none")
	}
	e.svc.Cfg.Cluster.Mode = ""
	if r := a.get("/"); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, msg) {
		t.Errorf("the dashboard does not say it: %d", r.StatusCode)
	}
	if r := a.get("/clients/" + c.ID); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, onPage) || strings.Contains(r.Body, `/clients/`+c.ID+`/config"`) {
		t.Errorf("the page of a client that may not use this server: %d", r.StatusCode)
	}
	if r := a.get("/clients/" + c.ID + "/config"); r.StatusCode == http.StatusOK {
		t.Error("a client that may not use this server gets its configuration")
	}
	if r := a.get("/clients/" + free.ID); strings.Contains(r.Body, onPage) || a.get("/clients/"+free.ID+"/config").StatusCode != http.StatusOK {
		t.Error("a client that may use this server is refused")
	}
	// Who cannot do anything about it is not told about the installation.
	e.user("dave", rbac.RoleViewer)
	if strings.Contains(e.login("dave").get("/").Body, msg) {
		t.Error("a viewer is told")
	}
	if yes, err := core.MainRestricted(ctx, e.svc.Cfg, e.svc.Store); !yes || err != nil {
		t.Errorf("restricted: %t %v", yes, err)
	}
}

// Counters of workers cannot make the totals wrap around.
func TestTotalsDoNotWrap(t *testing.T) {
	e := mainEnv(t)
	staff := e.group("staff")
	a := e.login("admin")
	a.post("/locations", url.Values{"name": {"berlin"}, "enabled": {"on"}, "endpoint": {"b.example.com"}, "listen_port": {"51820"},
		"firewall_backend": {"nftables"}, "groups": {staff.ID}})
	e.joinLocation(a, e.location("berlin"))
	l := e.location("berlin")
	c1, c2 := e.client("one", staff.ID, ""), e.client("two", staff.ID, "")
	now := time.Now()
	if err := e.svc.LocationReport(context.Background(), l, core.Report{Version: "1", Implementation: "wireguard", Peers: []wg.PeerStat{
		{PublicKey: c1.PublicKey, RxBytes: math.MaxInt64, TxBytes: math.MaxInt64, LatestHandshake: now},
		{PublicKey: c2.PublicKey, RxBytes: math.MaxInt64, TxBytes: 5, LatestHandshake: now},
	}}); err != nil {
		t.Fatal(err)
	}
	if r := a.get("/"); r.StatusCode != http.StatusOK || regexp.MustCompile(`-[0-9.]+ [KMGTPE]?i?B`).MatchString(r.Body) {
		t.Errorf("dashboard: %d with a negative total", r.StatusCode)
	}
	req, _ := http.NewRequest("GET", e.ts.URL+"/api/v1/metrics", nil)
	req.Header.Set("Authorization", "Bearer metrics-token-0123456789")
	r := a.do(req)
	if got := regexp.MustCompile(`"[rt]x_bytes_total":-?[0-9]+`).FindAllString(r.Body, -1); !slices.Equal(got, []string{`"rx_bytes_total":9223372036854775807`, `"tx_bytes_total":9223372036854775807`}) {
		t.Errorf("metrics %d: %v", r.StatusCode, got)
	}
}

// The configuration that is shown says which location it is for.
func TestConfigViewNamesLocation(t *testing.T) {
	e := mainEnv(t)
	a := e.login("admin")
	c := e.client("phone", "", "")
	path := "/clients/" + c.ID + "/config?view=1"
	if r := a.get(path); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `<h4 class="qr-title">`) {
		t.Errorf("status %d: %s", r.StatusCode, r.Body)
	}
	// With one server there is nothing to name.
	e2 := newEnv(t)
	c = e2.client("phone", "", "")
	if r := e2.login("admin").get("/clients/" + c.ID + "/config?view=1"); r.StatusCode != http.StatusOK || strings.Contains(r.Body, "qr-title") {
		t.Errorf("status %d: %s", r.StatusCode, r.Body)
	}
}
