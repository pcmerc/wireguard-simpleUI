package web

import (
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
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

// recentAuth reports whether the signed-in user authenticated (signed in or
// confirmed their identity) within reauthWindow.
func (s *Server) recentAuth(r *http.Request) bool {
	rc := getRC(r)
	if rc.session == nil || rc.user == nil {
		return false
	}
	now := s.now()
	if now.Sub(time.Unix(rc.session.CreatedAt, 0)) < reauthWindow {
		return true
	}
	return now.Sub(s.stepUp.get(rc.session.IDHash)) < reauthWindow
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
	Providers []*auth.Provider
}

func (s *Server) reauthData(r *http.Request) *reauthPage {
	rc := getRC(r)
	d := &reauthPage{Next: safeNext(r.FormValue("next")), Password: rc.user.PasswordHash != "", TOTP: rc.user.TOTPEnabled}
	if ids, err := s.svc.Store.ListSSOIdentities(r.Context(), rc.user.ID); err == nil {
		for _, id := range ids {
			if p, ok := s.providers[id.Provider]; ok {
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
	if !s.reauth(r, rc.user) {
		s.audit(r, "reauth.failed", rc.user.Username, "")
		s.render(w, r, http.StatusUnprocessableEntity, "reauth", &Page{Title: "reauth.title", Data: d, Errors: []string{"flash.err_reauth"}})
		return
	}
	s.stepUp.mark(rc.session.IDHash, s.now())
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
