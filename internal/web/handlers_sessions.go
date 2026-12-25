package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// sessionRow is a session as the profile and the user page list it.
type sessionRow struct {
	// Ref names the session in forms. It is derived from the stored hash of
	// the session's token, so a page holds neither.
	Ref       string
	Browser   string // "Firefox", or "" when not recognised
	OS        string // "Windows", or "" when not recognised
	UserAgent string
	IP        string
	CreatedAt int64
	LastSeen  int64
	Current   bool // the session of this request
}

// sessionRef returns the name of the session idHash in forms.
func sessionRef(idHash string) string {
	sum := sha256.Sum256([]byte("wgsui session ref\x00" + idHash))
	return hex.EncodeToString(sum[:16])
}

// activeSessions returns the sessions the account userID is signed in with.
func (s *Server) activeSessions(r *http.Request, userID string) ([]*store.Session, error) {
	now := time.Now()
	return s.svc.Store.ListSessions(r.Context(), userID, now.Unix(), now.Add(-s.cfg.Session.IdleTimeout).Unix())
}

func (s *Server) sessionRows(r *http.Request, userID string) ([]sessionRow, error) {
	list, err := s.activeSessions(r, userID)
	if err != nil {
		return nil, err
	}
	cur := getRC(r).session
	rows := make([]sessionRow, 0, len(list))
	for _, ss := range list {
		row := sessionRow{Ref: sessionRef(ss.IDHash), UserAgent: ss.UserAgent, IP: ss.IP, CreatedAt: ss.CreatedAt,
			LastSeen: ss.LastSeen, Current: cur != nil && ss.IDHash == cur.IDHash}
		row.Browser, row.OS = describeAgent(ss.UserAgent)
		rows = append(rows, row)
	}
	return rows, nil
}

// endSession ends the session of the account u that ref names, other than
// the one the request came with, which only a sign-out ends. It returns
// store.ErrNotFound when the account has no such session.
func (s *Server) endSession(r *http.Request, u *store.User, ref string) error {
	list, err := s.activeSessions(r, u.ID)
	if err != nil {
		return err
	}
	cur := getRC(r).session
	for _, ss := range list {
		if sessionRef(ss.IDHash) != ref || (cur != nil && ss.IDHash == cur.IDHash) {
			continue
		}
		if err := s.svc.Store.EndSession(r.Context(), u.ID, ss.IDHash); err != nil {
			return err
		}
		s.audit(r, "user.session_ended", u.Username, sessionLabel(ss))
		return nil
	}
	return store.ErrNotFound
}

// sessionLabel describes a session in the audit log.
func sessionLabel(ss *store.Session) string {
	b, o := describeAgent(ss.UserAgent)
	var parts []string
	if b != "" {
		parts = append(parts, b)
	}
	if o != "" {
		parts = append(parts, o)
	}
	if ss.IP != "" {
		parts = append(parts, ss.IP)
	}
	return strings.Join(append(parts, "signed in "+time.Unix(ss.CreatedAt, 0).UTC().Format(time.RFC3339)), ", ")
}

// handleSessionEnd ends one of the user's own sessions, or all but the one
// of this request. That needs a recent sign-in: whoever has a session that is
// not theirs could otherwise end each one that its user starts.
func (s *Server) handleSessionEnd(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if !s.requireRecentAuth(w, r, "/profile") {
		return
	}
	if r.PostFormValue("all") != "" {
		if err := s.svc.Store.DeleteUserSessions(r.Context(), rc.user.ID, rc.session.IDHash); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "user.sessions_revoked", rc.user.Username, "all but the current session")
		redirect(w, r, "/profile?flash=flash.sessions_revoked")
		return
	}
	switch err := s.endSession(r, rc.user, r.PostFormValue("session")); {
	case errors.Is(err, store.ErrNotFound):
		// It ended meanwhile, or never was one of this account's.
		redirect(w, r, "/profile?flash=flash.err_session_gone")
	case err != nil:
		s.serverError(w, r, err)
	default:
		redirect(w, r, "/profile?flash=flash.session_ended")
	}
}

// agents are the browsers and systems describeAgent knows, in the order
// their marks are looked for: many browsers also name the ones they are
// compatible with.
var (
	browserMarks = [][2]string{
		{"Edg/", "Edge"}, {"EdgA/", "Edge"}, {"EdgiOS/", "Edge"},
		{"OPR/", "Opera"}, {"SamsungBrowser/", "Samsung Internet"},
		{"FxiOS/", "Firefox"}, {"Firefox/", "Firefox"},
		{"CriOS/", "Chrome"}, {"Chrome/", "Chrome"},
		{"Safari/", "Safari"},
	}
	osMarks = [][2]string{
		{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"},
		{"Windows", "Windows"}, {"CrOS", "ChromeOS"}, {"Mac OS X", "macOS"}, {"Linux", "Linux"},
	}
)

// describeAgent names the browser and the system a User-Agent claims to be
// ("" when it is not one of the usual ones). The browser chooses what it
// sends, so this only helps the user recognise their sessions.
func describeAgent(ua string) (browser, system string) {
	for _, m := range browserMarks {
		if strings.Contains(ua, m[0]) {
			browser = m[1]
			break
		}
	}
	for _, m := range osMarks {
		if strings.Contains(ua, m[0]) {
			system = m[1]
			break
		}
	}
	return browser, system
}
