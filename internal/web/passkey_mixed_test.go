package web

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
)

// noLimits forgets the attempts so far, and allows many more.
func (e *env) noLimits() {
	big := func() *auth.RateLimiter { return auth.NewRateLimiterPer(1_000_000, time.Hour) }
	e.srv.loginIP, e.srv.loginNet, e.srv.loginUser, e.srv.mfa, e.srv.mfaSignIn = big(), big(), big(), big(), big()
}

// answer is the answer of a passkey of who to a ceremony of kind that the
// browser from began; n counts the ceremonies of its kind there.
type answer struct {
	who, kind string
	from      *browser
	n         int
	body      string
	used      bool
}

// Answers of the passkeys of two accounts are sent to every page that takes
// one, by every browser, in any order: an answer counts once, for what it was
// made for, from the browser that asked for it, unless that asked anew.
func TestPasskeyAnswersMixedUp(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	keys := map[string]*webauthntest.Authenticator{}
	for _, name := range []string{"dave", "erin"} {
		e.user(name, rbac.RoleUser)
		keys[name] = webauthntest.New(pkOrigin)
		if r := e.login(name).addPasskey(keys[name], name); r.StatusCode != http.StatusOK {
			t.Fatalf("add: %d", r.StatusCode)
		}
	}
	paths := map[string][2]string{
		"signin":  {"/login/passkey/begin", "/login/passkey"},
		"second":  {"/login/2fa/passkey/begin", "/login/2fa/passkey"},
		"confirm": {"/reauth/passkey/begin", "/reauth/passkey"},
	}
	sessions := func(name string) (full int) {
		all, err := e.svc.Store.ListSessions(ctx, e.users[name].ID, time.Now().Unix(), 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range all {
			if !s.MFAPending {
				full++
			}
		}
		return full
	}
	accepted, refused := 0, 0
	// What is tried is drawn: go on until there was enough of both.
	for i := 0; i < 12 || i < 60 && (accepted < 3 || refused < 3); i++ {
		// The limits are not what is tried here.
		e.noLimits()
		type place struct {
			b    *browser
			kind string
			who  string // the account that is, or half is, signed in there
			n    int
		}
		var places []*place
		for _, name := range []string{"dave", "erin"} {
			anon := e.anon()
			anon.get("/login")
			places = append(places, &place{b: anon, kind: "signin"},
				&place{b: e.passwordStep(name), kind: "second", who: name},
				&place{b: e.sessionWithoutProof(name), kind: "confirm", who: name})
		}
		var answers []*answer
		for range 2 {
			for _, p := range places {
				reply, status := p.b.begin(paths[p.kind][0])
				if reply.Options == nil {
					t.Fatalf("%s: %d %+v", p.kind, status, reply)
				}
				p.n++
				for name, a := range keys {
					c := a.Credentials[0]
					body, err := a.Assert(c, webauthntest.Challenge(reply.Options), "localhost")
					if err != nil {
						t.Fatal(err)
					}
					answers = append(answers, &answer{who: name, kind: p.kind, from: p.b, n: p.n, body: string(body)})
				}
			}
		}
		// One post for each browser: a second one would find its ceremony
		// gone in any case.
		rand.Shuffle(len(places), func(i, j int) { places[i], places[j] = places[j], places[i] })
		for _, p := range places {
			a := answers[rand.IntN(len(answers))]
			if rand.IntN(2) == 0 { // the right one more often
				for _, x := range answers {
					if x.from == p.b && x.n == p.n && (p.who == "" || x.who == p.who) {
						a = x
					}
				}
			}
			want := !a.used && a.from == p.b && a.kind == p.kind && a.n == p.n && (p.who == "" || p.who == a.who)
			before := map[string]int{"dave": sessions("dave"), "erin": sessions("erin")}
			r := p.b.post(paths[p.kind][1], url.Values{"credential": {a.body}})
			ok := r.StatusCode == http.StatusSeeOther && !strings.HasPrefix(r.Header.Get("Location"), "/login")
			if ok != want {
				t.Fatalf("%s of %q with an answer of %s for %s, its own %t, %d of %d: %d %s", p.kind, p.who, a.who, a.kind, a.from == p.b, a.n, p.n, r.StatusCode, r.Header.Get("Location"))
			}
			for name, n := range before {
				grown := sessions(name) - n
				if wantN := want && p.kind != "confirm" && a.who == name; (grown == 1) != wantN || grown < 0 || grown > 1 {
					t.Fatalf("%s with an answer of %s: %s has %d more sessions", p.kind, a.who, name, grown)
				}
			}
			if !ok {
				refused++
				continue
			}
			accepted++
			a.used = true
			// Sent again, by the same browser and from everywhere.
			for _, q := range places {
				n := sessions("dave") + sessions("erin")
				r := q.b.post(paths[a.kind][1], url.Values{"credential": {a.body}})
				if sessions("dave")+sessions("erin") > n || (a.kind == "confirm" && q.b == p.b && r.StatusCode == http.StatusSeeOther) {
					t.Fatalf("%s: an answer counted twice: %d", a.kind, r.StatusCode)
				}
			}
			break // the browsers were used up by that
		}
	}
	t.Logf("%d accepted, %d refused", accepted, refused)
	if accepted < 3 || refused < 3 {
		t.Error("one of the two was hardly tried")
	}
}

// The same answer sent twice at the same moment signs in once; and one sent
// while its passkey is removed, or while its account is disabled, leaves no
// session behind.
func TestPasskeyAnswerDuringChange(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	e.noLimits()
	admin := e.login("admin")
	for i, change := range []string{"twice", "removed", "disabled", "reset"} {
		for j := range 3 {
			name := fmt.Sprintf("u%d-%d", i, j)
			e.user(name, rbac.RoleUser)
			a := webauthntest.New(pkOrigin)
			own := e.login(name)
			own.addPasskey(a, "Key")
			id := e.users[name].ID
			ks, err := e.svc.Store.ListPasskeys(ctx, id)
			if err != nil || len(ks) != 1 {
				t.Fatal(ks, err)
			}
			b := e.anon()
			b.get("/login")
			reply, status := b.begin("/login/passkey/begin")
			if reply.Options == nil {
				t.Fatal(status)
			}
			body, err := a.Get(reply.Options, nil)
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"credential": {string(body)}}
			page := "/users/" + id
			edit := formOf(admin.get(page).Body, page)
			edit.Del("csrf_token")
			edit.Set("disabled", "on")
			var r1, r2 result
			var wg sync.WaitGroup
			start := make(chan struct{})
			wg.Go(func() { <-start; r1 = b.post("/login/passkey", form) })
			wg.Go(func() {
				<-start
				switch change {
				case "twice":
					// Another tab of the same browser.
					r2 = b.post("/login/passkey", form)
				case "removed":
					r2 = own.post("/profile/passkeys/"+ks[0].ID+"/delete", nil)
				case "disabled":
					r2 = admin.post(page, edit)
				case "reset":
					r2 = admin.post(page+"/action", url.Values{"action": {"reset_2fa"}})
				}
			})
			close(start)
			wg.Wait()
			all, err := e.svc.Store.ListSessions(ctx, id, time.Now().Unix(), 0)
			if err != nil {
				t.Fatal(err)
			}
			in := r1.StatusCode == http.StatusSeeOther
			switch change {
			case "twice":
				if in == (r2.StatusCode == http.StatusSeeOther) || len(all) != 2 {
					t.Errorf("%s: %d and %d, %d sessions", change, r1.StatusCode, r2.StatusCode, len(all))
				}
			case "removed":
				// Its own session stays; the other one ends with the passkey.
				if r2.StatusCode != http.StatusSeeOther || len(all) != 1 {
					t.Errorf("%s: %d and %d %s, %d sessions", change, r1.StatusCode, r2.StatusCode, r2.Header.Get("Location"), len(all))
				}
			default:
				if r2.StatusCode >= 400 || len(all) != 0 {
					t.Errorf("%s: %d and %d, %d sessions", change, r1.StatusCode, r2.StatusCode, len(all))
				}
			}
			if ks, err := e.svc.Store.ListPasskeys(ctx, id); err != nil || len(ks) != map[string]int{"twice": 1, "disabled": 1}[change] {
				t.Errorf("%s: %d passkeys, %v", change, len(ks), err)
			}
			t.Logf("%s: %d, %d", change, r1.StatusCode, r2.StatusCode)
		}
	}
}
