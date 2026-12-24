package web

import (
	"net/http"
	"net/url"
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

func (st *stepUps) get(session string) time.Time {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.at[session]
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
	s.audit(r, "reauth.required", r.URL.Path, "")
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
	if failed := s.reauth(r, rc.user); failed != "" {
		s.audit(r, "reauth.failed", rc.user.Username, "")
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
