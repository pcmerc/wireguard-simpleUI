package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func (e *env) confirmEmail(u *store.User, addr string) {
	e.t.Helper()
	u.Email, u.EmailVerified = addr, true
	if err := e.svc.Store.UpdateUser(context.Background(), u); err != nil {
		e.t.Fatal(err)
	}
}

// "ſam@" (U+017F) is another mailbox than "sam@", although strings.EqualFold
// says they are equal: changing to it needs re-authentication, warns the old
// address and drops the confirmation, like any other change.
func TestProfileEmailComparesExactly(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sam := e.user("sam", rbac.RoleUser)
	e.confirmEmail(sam, "sam@example.test")
	b := e.login("sam")
	form := url.Values{"display_name": {"Sam"}, "email": {"\u017fam@example.test"}}
	if r := b.post("/profile", form); r.StatusCode != 422 {
		t.Fatalf("changed without re-authentication: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(ctx, sam.ID); got.Email != "sam@example.test" || !got.EmailVerified {
		t.Fatalf("after the refusal: %q verified=%t", got.Email, got.EmailVerified)
	}
	form.Set("password", testPassword)
	if r := b.post("/profile", form); r.StatusCode != 303 {
		t.Fatalf("with the password: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(ctx, sam.ID); got.Email != "\u017fam@example.test" || got.EmailVerified {
		t.Fatalf("after the change: %q verified=%t", got.Email, got.EmailVerified)
	}

	// The same address in another case is no change: no password needed,
	// and the confirmation stays.
	e.confirmEmail(sam, "sam@example.test")
	if r := b.post("/profile", url.Values{"display_name": {"Sam"}, "email": {"Sam@Example.TEST"}}); r.StatusCode != 303 {
		t.Fatalf("same address: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(ctx, sam.ID); got.Email != "sam@example.test" || !got.EmailVerified {
		t.Fatalf("same address: %q verified=%t", got.Email, got.EmailVerified)
	}
}

// An administrator's change between fold variants is a change too: it needs
// a recent sign-in, and pending account links stop working.
func TestAdminEmailChangeComparesExactly(t *testing.T) {
	e := newEnv(t)
	sam := e.user("sam", rbac.RoleUser)
	e.confirmEmail(sam, "sam@example.test")
	admin := e.sessionWithoutProof("admin")
	form := url.Values{"username": {"sam"}, "email": {"\u017fam@example.test"}, "role": {rbac.RoleUser}, "email_verified": {"on"}}
	r := admin.post("/users/"+sam.ID, form)
	if r.StatusCode != 303 || !strings.Contains(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("changed without a recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if got, _ := e.svc.Store.GetUser(context.Background(), sam.ID); got.Email != "sam@example.test" {
		t.Fatalf("email changed to %q", got.Email)
	}
}

// Addresses whose lower-cased spelling is another mailbox's are refused in
// every form, rather than stored as that other mailbox.
func TestFormsRefuseAddressesThatLowerCaseToAnother(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	b := e.login("bob")
	for _, addr := range []string{"ceo@f\u0130ntech.example", "\u212Aate@example.test", "ceo@\uff46intech.example"} {
		form := url.Values{"display_name": {"Bob"}, "email": {addr}, "password": {testPassword}}
		if r := b.post("/profile", form); r.StatusCode != 422 || !strings.Contains(r.Body, "email address is invalid") {
			t.Errorf("profile took %q: %d", addr, r.StatusCode)
		}
		if got, _ := e.svc.Store.GetUser(context.Background(), bob.ID); got.Email != "" {
			t.Fatalf("profile stored %q", got.Email)
		}
	}
	admin := e.login("admin")
	form := url.Values{"username": {"carol"}, "email": {"ceo@f\u0130ntech.example"}, "role": {rbac.RoleUser}, "password": {"Carol-Passw0rd-123"}}
	if r := admin.post("/users", form); r.StatusCode != 422 {
		t.Errorf("admin form took the address: %d", r.StatusCode)
	}
	e.enableMail()
	if r := admin.post("/users/import", url.Values{"access": {"invite"}, "csv": {"username,email\ndan,ceo@f\u0130ntech.example\n"}}); r.StatusCode != 422 || !strings.Contains(r.Body, htmlText(e.srv.i18n.T("en", "import.err_email"))) {
		t.Errorf("user import took the address: %d", r.StatusCode)
	}
	c := e.client("laptop", "", "")
	if r := admin.saveClient(c.ID, url.Values{"name": {"laptop"}, "email": {"ceo@f\u0130ntech.example"}}); r.StatusCode != 422 {
		t.Errorf("client form took the address: %d", r.StatusCode)
	}
	if got := e.reload(c); got.Email != "" {
		t.Errorf("client email %q", got.Email)
	}
}

// A self-service user may email a client link only to their own confirmed
// address; a fold variant of it is another mailbox.
func TestUserCannotEmailLinksToFoldVariant(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	sam := e.user("sam", rbac.RoleUser)
	e.confirmEmail(sam, "sam@example.test")
	c := e.client("phone", "", sam.ID)
	for _, tc := range []struct{ own, client string }{
		{"sam@example.test", "\u017fam@example.test"},
		{"kate@example.test", "\u212Aate@example.test"},
	} {
		e.confirmEmail(sam, tc.own)
		c.Email = tc.client
		if err := e.save(c); err != nil {
			t.Fatal(err)
		}
		r := e.login("sam").post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}})
		if !strings.Contains(r.Header.Get("Location"), "flash.err_link_own_email") {
			t.Errorf("user with %s emailed %q: %d %s", tc.own, tc.client, r.StatusCode, r.Header.Get("Location"))
		}
	}
}
