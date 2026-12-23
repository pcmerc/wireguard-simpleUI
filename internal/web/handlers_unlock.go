package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Clients that need a sign-in are unlocked here by their owner, and by
// nobody else: administrators can exempt a client instead.

// lockWatch makes the service look for locked clients after every request
// that may have ended someone's sessions (which locks their clients). It
// does so after the response was written: it may be for someone who is
// disconnected by it.
func (s *Server) lockWatch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.svc.CheckUnlocks()
		}
	})
}

// unlockURL is where users unlock their clients.
func (s *Server) unlockURL() string { return strings.TrimRight(s.cfg.BaseURL, "/") + "/unlock" }

// ownGated returns the user's own clients that need a sign-in to work.
func (s *Server) ownGated(r *http.Request) ([]clientRow, error) {
	clients, err := s.svc.Store.ListClients(r.Context(), store.ClientScope{OwnerID: getRC(r).user.ID})
	if err != nil || len(clients) == 0 {
		return nil, err
	}
	a, err := s.svc.Store.ReadAccess(r.Context())
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []clientRow
	for _, c := range clients {
		if a.SignInHours(c) > 0 && c.Enabled && !c.Expired(now) {
			out = append(out, clientRow{Client: c, SignInHours: a.SignInHours(c), UnlockedUntil: a.UnlockedUntil(c, now)})
		}
	}
	return out, nil
}

func (s *Server) handleUnlockPage(w http.ResponseWriter, r *http.Request) {
	rows, err := s.ownGated(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "unlock", &Page{Title: "unlock.title", Data: map[string]any{"Rows": rows}})
}

// handleUnlock unlocks or locks one of the user's own clients.
func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	c, err := s.svc.Store.GetClient(r.Context(), r.PostFormValue("client"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	if err != nil || c.OwnerID == "" || c.OwnerID != rc.user.ID {
		s.notFound(w, r)
		return
	}
	page := "/unlock"
	if r.PostFormValue("from") == "client" {
		page = "/clients/" + c.ID
	}
	if r.PostFormValue("action") == "lock" {
		switch err := s.svc.Store.LockClient(r.Context(), c.ID, rc.user.ID); {
		case err == nil:
			// Applied once this request is answered (lockWatch).
			s.audit(r, "client.locked", c.Name, "id="+c.ID)
		case !errors.Is(err, store.ErrNotFound): // else it is locked already
			s.serverError(w, r, err)
			return
		}
		redirect(w, r, page+"?flash=flash.client_locked")
		return
	}
	// A session that is merely still open does not unlock anything.
	if !s.requireRecentAuth(w, r, page) {
		return
	}
	until, err := s.svc.UnlockClient(r.Context(), c, rc.user.ID, rc.session.IDHash)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
	case errors.Is(err, store.ErrUserChanged): // the session has just ended
		redirect(w, r, "/login?next="+urlQueryEscape(page))
	case errors.Is(err, store.ErrChanged):
		redirect(w, r, page+"?flash=flash.err_unlock_changed")
	case errors.Is(err, store.ErrClientOff):
		redirect(w, r, page+"?flash=flash.err_unlock_off")
	case errors.Is(err, store.ErrNoSignIn):
		redirect(w, r, page+"?flash=flash.unlock_not_needed")
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, "client.unlocked", c.Name, "id="+c.ID+" until="+time.Unix(until, 0).UTC().Format(time.RFC3339))
		redirect(w, r, page+"?flash=flash.client_unlocked")
	}
}

// someNames joins the first names of a list that may be long.
func someNames(names []string) string {
	const most = 10
	if len(names) <= most {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:most], ", ") + ", … (+" + strconv.Itoa(len(names)-most) + ")"
}
