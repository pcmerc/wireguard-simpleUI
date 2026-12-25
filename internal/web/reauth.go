package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// reauthWindow is how long a sign-in or a confirmation counts as recent for
// sensitive actions (step-up authentication).
const reauthWindow = 10 * time.Minute

// stepUps records when a session last confirmed its user's identity.
type stepUps struct {
	mu sync.Mutex
	at map[string]time.Time // session ID hash -> time
}

func (st *stepUps) mark(session string, t time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.at == nil {
		st.at = map[string]time.Time{}
	}
	for k, v := range st.at {
		if t.Sub(v) > reauthWindow {
			delete(st.at, k)
		}
	}
	st.at[session] = t
}

// move takes the time of a session over to its new token.
func (st *stepUps) move(session, to string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if t, ok := st.at[session]; ok {
		delete(st.at, session)
		st.at[to] = t
	}
}

func (st *stepUps) get(session string) time.Time {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.at[session]
}

// maxRepeats is how many entries a session gets in reauthWindow for what it
// can bring about all the time (see repeats).
const maxRepeats = 10

// repeats counts what a session can bring about all the time, without
// changing anything: that it was asked to confirm its user's identity, or
// that a confirmation was refused unchecked, as there were too many. Each
// time would be an entry in the audit log.
type repeats struct {
	mu sync.Mutex
	by map[string]*repeated // session ID hash -> repeated
}

type repeated struct {
	user  string
	since time.Time
	seen  map[string]bool
	left  int    // out of the audit log
	first string // the action of the first of them
}

// String is what the audit log says about those that were left out.
func (e *repeated) String() string {
	return fmt.Sprintf("%d more in this session were not recorded since %s", e.left, e.since.UTC().Format(time.RFC3339))
}

// count counts action on target, by the session of user at time t, and reports
// whether to record it: once for each target in reauthWindow, and at most
// maxRepeats in all. last, when not nil, had some left out before that, and
// so had the ones of other sessions in over, which are forgotten now.
func (a *repeats) count(session, user, action, target string, t time.Time) (record bool, last *repeated, over []*repeated) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.by == nil {
		a.by = map[string]*repeated{}
	}
	e := a.by[session]
	if e == nil || t.Sub(e.since) > reauthWindow {
		if e != nil && e.left > 0 {
			last = e
		}
		delete(a.by, session)
		over = a.forget(func(e *repeated) bool { return t.Sub(e.since) > reauthWindow })
		e = &repeated{user: user, since: t, seen: map[string]bool{}}
		a.by[session] = e
	}
	what := action + " " + target
	if e.seen[what] || len(e.seen) >= maxRepeats {
		if e.left++; e.left == 1 {
			e.first = action
		}
		return false, last, over
	}
	e.seen[what] = true
	return true, last, over
}

// forget removes the sessions that old names, and returns those of them that
// had some left out (mu held).
func (a *repeats) forget(old func(*repeated) bool) []*repeated {
	var over []*repeated
	for k, e := range a.by {
		if !old(e) {
			continue
		}
		delete(a.by, k)
		if e.left > 0 {
			over = append(over, e)
		}
	}
	slices.SortFunc(over, func(a, b *repeated) int { return a.since.Compare(b.since) })
	return over
}

// close forgets every session and returns those that had some left out.
func (a *repeats) close() []*repeated {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.forget(func(*repeated) bool { return true })
}

// auditRepeated records action like audit, within the limits of a.
func (s *Server) auditRepeated(r *http.Request, a *repeats, action, target, details string) {
	rc := getRC(r)
	record, last, over := a.count(rc.session.IDHash, rc.user.Username, action, target, s.now())
	s.auditLeftOut(r.Context(), over)
	if !record {
		s.log.Info("audit (not recorded: over the limits)", "action", action, "target", target, "ip", rc.ip)
		return
	}
	if last != nil {
		if details != "" {
			details += "; "
		}
		details += last.String()
	}
	s.audit(r, action, target, details)
}

// auditLeftOut records how many entries were left out for sessions that did
// nothing of the kind since.
func (s *Server) auditLeftOut(ctx context.Context, over []*repeated) {
	for _, e := range over {
		s.svc.Audit(ctx, nil, "", e.first, e.user, e.String())
	}
}

// auditAsked records that the session of r was asked to confirm its user's
// identity.
func (s *Server) auditAsked(r *http.Request) {
	if getRC(r).session != nil {
		s.auditRepeated(r, &s.asked, "reauth.required", r.URL.Path, "")
	}
}

// auditUnconfirmed records under action that the identity of r's user was not
// confirmed, for the reason why (an errReauth text). What was checked is
// limited by mayConfirm, but not how often it is refused unchecked.
func (s *Server) auditUnconfirmed(r *http.Request, action, target, details, why string) {
	if why == errReauthLimited {
		s.auditRepeated(r, &s.unchecked, action, target, details)
		return
	}
	s.audit(r, action, target, details)
}

// recentAuth reports whether the signed-in user proved their identity within
// reauthWindow. A new session alone does not count: an SSO sign-in may have
// been completed silently by the provider's existing browser session. Only
// the checks that call markRecentAuth count: a password, a second factor, an
// OIDC sign-in that the provider was made to repeat, or, for accounts with
// nothing stronger, a GitHub sign-in.
func (s *Server) recentAuth(r *http.Request) bool {
	rc := getRC(r)
	if rc.session == nil || rc.user == nil {
		return false
	}
	return s.now().Sub(s.stepUp.get(rc.session.IDHash)) < reauthWindow
}

// markRecentAuth records that the current session's user just proved their
// identity.
func (s *Server) markRecentAuth(r *http.Request) {
	if rc := getRC(r); rc.session != nil {
		s.stepUp.mark(rc.session.IDHash, s.now())
	}
}

// ssoProvesIdentity reports whether a sign-in with p counts as proof of
// identity for u: OIDC providers are made to authenticate again; GitHub only
// counts for accounts without a password or second factor (an app or a
// passkey), which have no stronger way to confirm.
func ssoProvesIdentity(p *auth.Provider, u *store.User) bool {
	return p.ForcesReauth() || (u.PasswordHash == "" && !u.Has2FA())
}

// requireRecentAuth lets a sensitive action proceed only after a recent
// sign-in. Otherwise it sends the user to confirm their identity first and
// then back to page (where they repeat the action), and returns false.
func (s *Server) requireRecentAuth(w http.ResponseWriter, r *http.Request, page string) bool {
	if s.recentAuth(r) {
		return true
	}
	s.auditAsked(r)
	redirect(w, r, "/reauth?next="+url.QueryEscape(safeNext(page)))
	return false
}

type reauthPage struct {
	Next      string
	Password  bool
	TOTP      bool
	Passkey   bool
	Providers []*auth.Provider
}

func (s *Server) reauthData(r *http.Request) *reauthPage {
	rc := getRC(r)
	d := &reauthPage{Next: safeNext(r.FormValue("next")), Password: rc.user.PasswordHash != "", TOTP: s.totpAccepted(r, rc.user),
		Passkey: s.usesPasskey(rc.user)}
	if ids, err := s.svc.Store.ListSSOIdentities(r.Context(), rc.user.ID); err == nil {
		for _, id := range ids {
			if p, ok := s.providers[id.Provider]; ok && ssoProvesIdentity(p, rc.user) {
				d.Providers = append(d.Providers, p)
			}
		}
	}
	return d
}

func (s *Server) handleReauthPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "reauth", &Page{Title: "reauth.title", Data: s.reauthData(r)})
}

func (s *Server) handleReauth(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	d := s.reauthData(r)
	if failed, err := s.reauth(r, rc.user); err != nil {
		s.serverError(w, r, err)
		return
	} else if failed != "" {
		s.auditUnconfirmed(r, "reauth.failed", rc.user.Username, "", failed)
		s.render(w, r, http.StatusUnprocessableEntity, "reauth", &Page{Title: "reauth.title", Data: d, Errors: []string{failed}})
		return
	}
	s.markRecentAuth(r)
	s.audit(r, "reauth.success", rc.user.Username, "")
	redirect(w, r, d.Next+flashSep(d.Next)+"flash=flash.reauth_done")
}

func flashSep(u string) string {
	for i := 0; i < len(u); i++ {
		if u[i] == '?' {
			return "&"
		}
	}
	return "?"
}
