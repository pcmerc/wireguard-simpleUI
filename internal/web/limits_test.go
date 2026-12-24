package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// bigClient returns a client with as many networks as it can have, each
// written like format.
func (e *env) bigClient(name, format string) *store.Client {
	e.t.Helper()
	var ips []string
	for i := range 64 {
		ips = append(ips, fmt.Sprintf(format, 0x1000+i))
	}
	c, err := e.svc.CreateClient(context.Background(), core.ClientInput{Name: name, Enabled: true, Keepalive: -1, AllowedIPs: ips}, e.users["admin"].ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// A configuration that is too large for a QR code does not use up the link
// it was opened with, and a long one gets a code with less redundancy.
func TestQRTooLarge(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	c := e.bigClient("big", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:%x/128")
	if r := a.get("/clients/" + c.ID + "/qr.png"); r.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(r.Body, "too large for a QR code") {
		t.Errorf("own QR code: %d", r.StatusCode)
	}
	link := a.newLink(c, nil)
	v := e.anon()
	v.get(link)
	if r := v.post(link+"/qr", nil); r.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(r.Body, "too large for a QR code") {
		t.Errorf("QR code of a link: %d", r.StatusCode)
	}
	if r := v.post(link+"/download", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "PrivateKey") {
		t.Errorf("the link is used up: %d", r.StatusCode)
	}
	if r := v.post(link+"/download", nil); r.StatusCode == http.StatusOK {
		t.Error("the link works twice")
	}

	c = e.bigClient("long", "2001:db8:aaaa:bbbb:cccc:%x::/96")
	link = a.newLink(c, nil)
	v.get(link)
	if r := v.post(link+"/qr", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "data:image/png;base64,") {
		t.Errorf("QR code of a long configuration: %d", r.StatusCode)
	}
	if r := v.post(link+"/qr", nil); r.StatusCode == http.StatusOK {
		t.Error("the link works twice")
	}
}

// lockedBefore makes the account one that was locked for the longest time
// until a moment ago.
func (e *env) lockedBefore(u *store.User) {
	for range 20 {
		if err := e.svc.Store.RecordLoginFailure(context.Background(), u.ID, time.Now().Add(-time.Second).Unix()); err != nil {
			e.t.Fatal(err)
		}
	}
	e.srv.loginIP, e.srv.loginUser = auth.NewRateLimiter(100), auth.NewRateLimiter(100)
}

// Of guesses sent at the same moment, no more are checked than of those sent
// one after the other: the first wrong one locks the account.
func TestLockoutTogether(t *testing.T) {
	e := newEnv(t)
	u := e.user("bob", rbac.RoleUser)
	e.lockedBefore(u)
	before := e.fresh("bob").FailedLogins
	b := e.anon()
	b.get("/login")
	b.postTogether("/login", 10, func(i int) url.Values {
		return url.Values{"username": {[]string{"bob", " Bob", "BOB "}[i%3]}, "password": {fmt.Sprint("wrong-", i)}}
	})
	if n := e.fresh("bob").FailedLogins - before; n != 1 {
		t.Errorf("%d guesses were checked, want 1", n)
	}
	// One name does not wait for another.
	release, _ := e.srv.signIns.Lock(context.Background(), "bob")
	defer release()
	e.login("admin")
}

// stuck is the connection of a client that does not take its answer.
type stuck struct {
	*httptest.ResponseRecorder
	writes chan struct{} // closed when the answer is sent
	done   chan struct{}
}

func (s *stuck) Write(b []byte) (int, error) {
	select {
	case <-s.writes:
	default:
		close(s.writes)
	}
	<-s.done
	return len(b), nil
}

// Whoever does not take the answer to a sign-in keeps nobody else from
// signing in with that name.
func TestSignInDoesNotWaitForAnswers(t *testing.T) {
	e := newEnv(t)
	e.user("bob", rbac.RoleUser)
	req, _ := e.rawRequest("198.51.100.7", "/login", url.Values{"username": {"bob"}, "password": {"wrong"}})
	w := &stuck{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	var wg sync.WaitGroup
	wg.Go(func() { e.srv.Handler().ServeHTTP(w, req) })
	defer wg.Wait()
	defer close(w.done)
	select {
	case <-w.writes:
	case <-time.After(20 * time.Second):
		t.Fatal("no answer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	release, ok := e.srv.signIns.Lock(ctx, "bob")
	if !ok {
		t.Fatal("the name is locked while the answer is sent")
	}
	release()
	e.login("bob")
}

// Whoever knows only the password cannot use up the attempts with which the
// owner, who is signed in, changes it.
func TestSignInAttemptsAreTheirOwn(t *testing.T) {
	e := newEnv(t)
	dave := e.user("dave", rbac.RoleUser)
	owner := e.login("dave")
	e.enableApp(dave.ID)
	for range 2 {
		e.srv.mfa, e.srv.loginIP, e.srv.loginUser = auth.NewRateLimiter(6), auth.NewRateLimiter(1000), auth.NewRateLimiter(1000)
		thief := e.passwordStep("dave")
		for range 6 {
			thief.post("/login/2fa", url.Values{"code": {"000000"}})
		}
	}
	e.srv.mfa = auth.NewRateLimiter(6)
	// The account is limited at sign-in, from any address and session.
	if r := e.passwordStep("dave").post("/login/2fa", url.Values{"code": {"000000"}}); r.StatusCode != http.StatusSeeOther && r.StatusCode != http.StatusTooManyRequests {
		t.Errorf("one more attempt at sign-in: %d", r.StatusCode)
	}
	if n := e.auditCount("login.mfa_rate_limited", "dave"); n == 0 {
		t.Error("the attempts at sign-in have no limit")
	}
	r := owner.post("/profile/password", url.Values{"current_password": {testPassword}, "new_password": {"Another-Passw0rd-1"}, "confirm_password": {"Another-Passw0rd-1"}})
	if r.StatusCode != http.StatusSeeOther {
		t.Errorf("the owner cannot change the password: %d", r.StatusCode)
	}
}

// What a user changes is limited, except for what secures their account; an
// administrator's work is not.
func TestChangesPerHour(t *testing.T) {
	e := newEnv(t)
	u := e.user("usr", rbac.RoleUser)
	c := e.client("mine", "", u.ID)
	b := e.login("usr")
	e.srv.writes = auth.NewRateLimiterPer(3, time.Hour)
	for i := range 5 {
		r := b.post("/clients/"+c.ID+"/psk", url.Values{"action": {"set"}})
		if limited := r.StatusCode == http.StatusTooManyRequests; limited != (i >= 3) {
			t.Errorf("change %d: %d", i+1, r.StatusCode)
		}
	}
	if r := b.get("/clients/" + c.ID); r.StatusCode != http.StatusOK {
		t.Errorf("reading: %d", r.StatusCode)
	}
	for _, path := range []string{"/profile/sessions", "/profile", "/profile/2fa/disable", "/profile/2fa/recovery", "/profile/passkeys/x/delete", "/reauth"} {
		if r := b.post(path, url.Values{"display_name": {"U"}}); r.StatusCode == http.StatusTooManyRequests {
			t.Errorf("%s is limited", path)
		}
	}
	if r := b.post("/profile/password", url.Values{"current_password": {testPassword}, "new_password": {"Another-Passw0rd-1"}, "confirm_password": {"Another-Passw0rd-1"}}); r.StatusCode != http.StatusSeeOther {
		t.Errorf("changing the password: %d", r.StatusCode)
	}
	if r := b.post("/logout", nil); r.StatusCode != http.StatusSeeOther {
		t.Errorf("signing out: %d", r.StatusCode)
	}
	a := e.login("admin")
	for i := range 5 {
		if r := a.post("/clients/"+c.ID+"/psk", url.Values{"action": {"set"}}); r.StatusCode != http.StatusSeeOther {
			t.Errorf("an administrator's change %d: %d", i+1, r.StatusCode)
		}
	}
}

// The changes of one's own account are limited too, for each session: what a
// thief does in theirs does not keep the owner from anything.
func TestOwnChangesPerHour(t *testing.T) {
	e := newEnv(t)
	e.user("usr", rbac.RoleUser)
	thief, owner := e.login("usr"), e.login("usr")
	e.srv.ownWrites = auth.NewRateLimiterPer(3, time.Hour)
	limited := 0
	for range 10 {
		for _, r := range []result{
			thief.post("/profile/passkeys/x/rename", url.Values{"name": {"x"}}),
			thief.post("/reauth", url.Values{"password": {"wrong"}}),
		} {
			if r.StatusCode == http.StatusTooManyRequests {
				limited++
			}
		}
	}
	if n := e.auditCount("reauth.failed", "usr"); limited != 17 || n > 3 {
		t.Errorf("%d of 20 refused, %d entries", limited, n)
	}
	if r := owner.post("/profile/sessions", url.Values{"all": {"1"}}); r.StatusCode != http.StatusSeeOther {
		t.Errorf("the owner ends the sessions: %d", r.StatusCode)
	}
	if r := thief.get("/profile"); r.StatusCode != http.StatusSeeOther {
		t.Errorf("the thief is still signed in: %d", r.StatusCode)
	}
}

// Each time a configuration is shown is recorded, so a user can ask for it
// only so often.
func TestSecretsPerHour(t *testing.T) {
	e := newEnv(t)
	u := e.user("usr", rbac.RoleUser)
	c := e.client("mine", "", u.ID)
	b, a := e.login("usr"), e.login("admin")
	e.srv.secrets = auth.NewRateLimiterPer(3, time.Hour)
	for i := range 6 {
		path := "/clients/" + c.ID + []string{"/config", "/qr.png", "/config?view=1"}[i%3]
		r := b.get(path)
		if limited := r.StatusCode == http.StatusTooManyRequests; limited != (i >= 3) || limited && strings.Contains(r.Body, "PrivateKey") {
			t.Errorf("%s, time %d: %d", path, i+1, r.StatusCode)
		}
		if r := a.get(path); r.StatusCode != http.StatusOK {
			t.Errorf("an administrator, %s: %d", path, r.StatusCode)
		}
	}
	if n := e.auditCount("client.config_downloaded", "mine"); n != 1+2 {
		t.Errorf("%d downloads recorded", n)
	}
}

// A client has a limited number of links that work, whoever makes them.
func TestLinksPerClient(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	u := e.user("usr", rbac.RoleUser)
	e.confirmEmail(u, "usr@example.com")
	c := e.client("mine", "", u.ID)
	c.Email = "usr@example.com"
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	c = e.reload(c)
	b := e.login("usr")
	for range store.MaxActiveLinks {
		b.newLink(c, nil)
	}
	for _, x := range []struct {
		b    *browser
		form url.Values
	}{{b, nil}, {b, url.Values{"action": {"email"}}}, {e.login("admin"), nil}} {
		r := x.b.post("/clients/"+c.ID+"/otl", x.form)
		if loc := r.Header.Get("Location"); r.StatusCode != http.StatusSeeOther || !strings.HasSuffix(loc, "flash=flash.err_too_many_links") {
			t.Errorf("%v: %d %s", x.form, r.StatusCode, loc)
		}
	}
	if n, err := e.svc.Store.CountActiveOneTimeLinks(context.Background(), c.ID, time.Now().Unix()); err != nil || n != store.MaxActiveLinks {
		t.Errorf("%d links (%v)", n, err)
	}
	if n := len(rec.Messages()); n != 0 {
		t.Errorf("%d mails with a link that does not work", n)
	}
	b.post("/clients/"+c.ID+"/otl", url.Values{"action": {"revoke"}})
	b.newLink(c, nil)
}

// Which addresses have an account is told only after the password, a few
// times a day, and is recorded.
func TestAddressLookup(t *testing.T) {
	e := newEnv(t)
	e.setEmail(e.user("ceo", rbac.RoleUser), "ceo@corp.example")
	e.user("usr", rbac.RoleUser)
	b := e.login("usr")
	inUse := e.srv.i18n.T("en", "user.err_email_in_use")
	ask := func(addr, password string) result {
		e.srv.mfa, e.srv.mfaUser, e.srv.mfaSession, e.srv.loginUser = auth.NewRateLimiter(1000), auth.NewRateLimiter(1000), auth.NewRateLimiter(1000), auth.NewRateLimiter(1000)
		return b.post("/profile", url.Values{"display_name": {"U"}, "email": {addr}, "password": {password}})
	}
	if r := ask("ceo@corp.example", "wrong"); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, inUse) {
		t.Errorf("told without the password: %d", r.StatusCode)
	}
	before := e.auditCount("profile.email_change_failed", "usr")
	for i := range addressChangesPerDay {
		if r := ask("ceo@corp.example", testPassword); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, inUse) {
			t.Fatalf("attempt %d: %d", i+1, r.StatusCode)
		}
	}
	if n := e.auditCount("profile.email_change_failed", "usr") - before; n != addressChangesPerDay {
		t.Errorf("%d attempts recorded, want %d", n, addressChangesPerDay)
	}
	for _, addr := range []string{"ceo@corp.example", "free@corp.example"} {
		r := ask(addr, testPassword)
		if r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, inUse) || !strings.Contains(r.Body, e.srv.i18n.T("en", "profile.err_email_limit")) {
			t.Errorf("%s after the limit: %d", addr, r.StatusCode)
		}
	}
	if got := e.fresh("usr").Email; got != "" {
		t.Errorf("address %q", got)
	}
	// An address can always be removed: someone else may have set it.
	e.setEmail(e.fresh("usr"), "thief@evil.example")
	if r := ask("", testPassword); r.StatusCode != http.StatusSeeOther || e.fresh("usr").Email != "" {
		t.Errorf("removing the address: %d, %q", r.StatusCode, e.fresh("usr").Email)
	}
	// The rest of the profile can still be saved.
	if r := b.post("/profile", url.Values{"display_name": {"New name"}, "email": {""}}); r.StatusCode != http.StatusSeeOther || e.fresh("usr").DisplayName != "New name" {
		t.Errorf("other changes: %d", r.StatusCode)
	}
}

// Changing one's own address again and again does not make the server write
// to many others, nor carry a text there.
func TestAddressChangesAreNoRelay(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	e.user("usr", rbac.RoleUser)
	b := e.login("usr")
	address := func(i int) string { return fmt.Sprintf("other%d@pay-now.evil.example", i) }
	saved := 0
	for i := range 3 * addressChangesPerDay {
		r := b.post("/profile", url.Values{"display_name": {"Pay at https://evil.example"}, "email": {address(i)}, "password": {testPassword}})
		if r.StatusCode == http.StatusSeeOther {
			saved++
		}
	}
	if saved != addressChangesPerDay {
		t.Errorf("%d changes, want %d", saved, addressChangesPerDay)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(rec.Messages()) < saved-1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	msgs := rec.Messages()
	if len(msgs) != saved-1 { // the first change had no address before
		t.Errorf("%d mails, want %d", len(msgs), saved-1)
	}
	for i, m := range msgs {
		if m.To != address(i) || strings.Contains(m.ToName+m.Subject+m.Body, "evil.example") {
			t.Errorf("mail %d to %s:\n%s", i, m.To, m.Body)
		}
	}
}

// An operator who owns a client in a group they are not in may do with it
// what a user may, and not undo what others decided for it.
func TestOperatorOwnedElsewhere(t *testing.T) {
	e := newEnv(t)
	limited, mine := e.group("limited"), e.group("mine")
	op := e.user("oper", rbac.RoleOperator, "mine")
	c := e.client("opers-laptop", limited.ID, op.ID)
	b := e.login("oper")
	address := strings.Join(c.Addresses, ",")
	form := func(group string) url.Values {
		return url.Values{"name": {"renamed"}, "enabled": {"on"}, "group_id": {group}, "owner_id": {op.ID}, "addresses": {address}, "allowed_ips": {"0.0.0.0/0"}}
	}
	if _, err := e.svc.SetClientsEnabled(context.Background(), []*store.Client{c}, false, nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/enable", "/disable"} {
		if r := b.post("/clients/"+c.ID+path, nil); r.StatusCode != http.StatusForbidden && r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", path, r.StatusCode)
		}
	}
	b.saveClient(c.ID, form(mine.ID))
	if got := e.reload(c); got.Enabled || got.GroupID != limited.ID || got.Name != "renamed" {
		t.Errorf("after saving: enabled %t, group %s, name %s", got.Enabled, got.GroupID, got.Name)
	}
	if r := b.get("/clients/" + c.ID + "/config"); r.StatusCode != http.StatusOK {
		t.Errorf("their own configuration: %d", r.StatusCode)
	}

	// In a group of theirs, they may.
	d := e.client("in-group", mine.ID, op.ID)
	if r := b.post("/clients/"+d.ID+"/disable", nil); r.StatusCode != http.StatusSeeOther || e.reload(d).Enabled {
		t.Errorf("disable in their group: %d", r.StatusCode)
	}
}

// What routed networks clients have that an operator does not see is not
// told: only that there is one.
func TestRoutedNetworksOfOthers(t *testing.T) {
	e := newEnv(t)
	other, mine := e.group("other"), e.group("mine")
	for name, in := range map[string]core.ClientInput{
		"site":    {GroupID: other.ID, RoutedIPs: []string{"10.77.12.0/24"}},
		"my-site": {GroupID: mine.ID, RoutedIPs: []string{"10.99.7.0/24"}},
	} {
		in.Name, in.Enabled, in.Keepalive = name, true, -1
		if _, err := e.svc.CreateClient(context.Background(), in, e.users["admin"].ID); err != nil {
			t.Fatal(err)
		}
	}
	e.user("oper", rbac.RoleOperator, "mine")
	oper, admin := e.login("oper"), e.login("admin")
	for _, tc := range []struct {
		b    *browser
		net  string
		has  string
		hide string
	}{
		{oper, "10.64.0.0/12", "overlaps a network used by another client", "10.77.12.0"},
		{oper, "10.96.0.0/12", "overlaps 10.99.7.0/24 used by another client", "10.77.12.0"},
		{admin, "10.64.0.0/12", "overlaps 10.77.12.0/24 used by another client", "10.99.7.0"},
	} {
		r := tc.b.post("/clients", url.Values{"name": {"x"}, "group_id": {mine.ID}, "enabled": {"on"}, "routed_ips": {tc.net}})
		if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, tc.has) || strings.Contains(r.Body, tc.hide) {
			t.Errorf("%s: %d, want %q and not %q", tc.net, r.StatusCode, tc.has, tc.hide)
		}
	}
}

// A name in the details of an entry does not read like more of them.
func TestDetailsOfNames(t *testing.T) {
	ch := &store.AlertChannel{Name: "ops", Format: "slack", Language: "en", Enabled: true, Secret: "x"}
	renamed, off := *ch, *ch
	renamed.Name = "ops2; new signing secret; turned off"
	off.Name, off.Secret, off.Enabled = "ops2", "y", false
	a, b := channelDiff(ch, &renamed).entries(), channelDiff(ch, &off).entries()
	if a[0] == b[0] || !strings.Contains(a[0], `"ops2; new signing secret; turned off"`) {
		t.Errorf("a new name reads like other changes: %q and %q", a, b)
	}
	if x, y := passkeyDetails(&store.Passkey{Name: "key (synced)"}), passkeyDetails(&store.Passkey{Name: "key", BackupEligible: true}); x == y {
		t.Errorf("a passkey's name reads like a synced one: %q", x)
	}
}
