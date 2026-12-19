package web

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func autoProvider() *auth.Provider {
	return &auth.Provider{Cfg: config.ProviderConfig{ID: "corp", DisplayName: "Corp", AutoCreate: true, SyncOnLogin: true}}
}

func (e *env) signIn(p *auth.Provider, subject, email string, role string) (*store.User, error) {
	r := httptest.NewRequest("GET", "/auth/corp/callback", nil)
	return e.srv.resolveSSOUser(r, p, &auth.Identity{Subject: subject, Email: email, EmailVerified: true, Name: "Jo"}, auth.Decision{Allowed: true, Role: role})
}

func (e *env) links(u *store.User) []string {
	e.t.Helper()
	ls, err := e.svc.Store.ListSSOIdentities(context.Background(), u.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, l := range ls {
		out = append(out, l.Provider+"/"+l.Subject)
	}
	return out
}

// When the provider later gives an account's address to another person (a
// reused mailbox), their new identity must not be linked to the account by
// that address.
func TestSSOSecondSubjectNotLinkedByEmail(t *testing.T) {
	e := newEnv(t)
	p := autoProvider()
	jo, err := e.signIn(p, "employee-1", "jo@example.test", rbac.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.signIn(p, "employee-2", "jo@example.test", rbac.RoleUser)
	if err == nil {
		t.Fatalf("second subject signed in to %s", u.Username)
	}
	if ae, ok := errors.AsType[*ssoAccountError](err); !ok || ae.user.ID != jo.ID {
		t.Fatalf("refusal not recorded for the account: %v", err)
	}
	if got := e.links(jo); len(got) != 1 || got[0] != "corp/employee-1" {
		t.Fatalf("links: %v", got)
	}
	// The first identity still signs in, and another provider still links.
	if u, err := e.signIn(p, "employee-1", "jo@example.test", rbac.RoleUser); err != nil || u.ID != jo.ID {
		t.Fatalf("first identity: %v %v", u, err)
	}
	gh := &auth.Provider{Cfg: config.ProviderConfig{ID: "github", DisplayName: "GitHub"}}
	if u, err := e.signIn(gh, "42", "jo@example.test", rbac.RoleUser); err != nil || u.ID != jo.ID {
		t.Fatalf("other provider: %v %v", u, err)
	}
}

// A refused sign-in to a disabled account changes nothing: no link, and no
// role from the provider's mapping.
func TestSSODisabledAccountUnchanged(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := autoProvider()
	// Linked by address.
	dis := e.user("dis", rbac.RoleUser)
	dis.Email, dis.EmailVerified, dis.Disabled = "dis@example.test", true, true
	if err := e.svc.Store.UpdateUser(ctx, dis); err != nil {
		t.Fatal(err)
	}
	if _, err := e.signIn(p, "dis-1", "dis@example.test", rbac.RoleAdmin); err == nil {
		t.Fatal("disabled account signed in")
	} else if ae, ok := errors.AsType[*ssoAccountError](err); !ok || ae.user.ID != dis.ID || !strings.Contains(ae.reason, "disabled") {
		t.Fatalf("refusal: %v", err)
	}
	if got := e.links(dis); len(got) != 0 {
		t.Fatalf("disabled account linked: %v", got)
	}
	// Already linked.
	old := e.user("old", rbac.RoleUser)
	if err := e.svc.Store.LinkSSOIdentity(ctx, &store.SSOIdentity{Provider: "corp", Subject: "old-1", UserID: old.ID, Email: "old@example.test"}); err != nil {
		t.Fatal(err)
	}
	old.Disabled = true
	if err := e.svc.Store.UpdateUser(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, err := e.signIn(p, "old-1", "old@example.test", rbac.RoleAdmin); err == nil {
		t.Fatal("disabled linked account signed in")
	}
	for _, u := range []*store.User{dis, old} {
		if got, _ := e.svc.Store.GetUser(ctx, u.ID); got.Role != rbac.RoleUser || !got.Disabled {
			t.Fatalf("%s: role %s disabled=%t", u.Username, got.Role, got.Disabled)
		}
	}
}

// Two identities with one address signing in at the same time get one
// account between them, linked to one of them.
func TestSSOConcurrentAutoCreate(t *testing.T) {
	e := newEnv(t)
	p := autoProvider()
	for i := range 15 {
		email := fmt.Sprintf("pair%d@example.test", i)
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 2)
		for j := range 2 {
			wg.Go(func() {
				<-start
				_, errs[j] = e.signIn(p, fmt.Sprintf("p%d-%d", i, j), email, rbac.RoleUser)
			})
		}
		close(start)
		wg.Wait()
		users, err := e.svc.Store.FindUsersByEmail(context.Background(), email)
		if err != nil {
			t.Fatal(err)
		}
		if len(users) != 1 {
			t.Fatalf("round %d: %d accounts with the address (%v)", i, len(users), errs)
		}
		if got := e.links(users[0]); len(got) != 1 {
			t.Fatalf("round %d: links %v", i, got)
		}
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("round %d: errors %v", i, errs)
		}
	}
}

// The provider's name is made to fit the display name field, so the account
// is created on every database and restores onto any other.
func TestSSODisplayNameFits(t *testing.T) {
	e := newEnv(t)
	p := autoProvider()
	for i, tc := range []struct{ name, want string }{
		{"Jo Doe", "Jo Doe"},
		{"Eve\nAdmin\a", "Eve Admin"},
		{"  spaced \t out  ", "spaced out"},
		{strings.Repeat("N", 300), strings.Repeat("N", 128)},
		{strings.Repeat("ñ", 200), strings.Repeat("ñ", 128)},
		{"bad\xffbyte", "badbyte"},
		{"\x00\x01", ""},
	} {
		r := httptest.NewRequest("GET", "/auth/corp/callback", nil)
		id := &auth.Identity{Subject: fmt.Sprintf("n%d", i), Email: fmt.Sprintf("n%d@example.test", i), EmailVerified: true, Name: tc.name}
		u, err := e.srv.resolveSSOUser(r, p, id, auth.Decision{Allowed: true, Role: rbac.RoleUser})
		if err != nil {
			t.Fatalf("%q: %v", tc.name, err)
		}
		got, _ := e.svc.Store.GetUser(context.Background(), u.ID)
		if got.DisplayName != tc.want || utf8.RuneCountInString(got.DisplayName) > 128 {
			t.Errorf("%q: display name %q, want %q", tc.name, got.DisplayName, tc.want)
		}
	}
}
