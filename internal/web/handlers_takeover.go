package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// takeOverTime is for how long a preview can be confirmed.
const takeOverTime = time.Hour

type takeOverForm struct {
	MaxPeers int
	Plan     *core.TakeOverPlan
	Rows     []takeOverRow
	Groups   []groupChoice
	GroupID  string
	// Sealed is the uploaded file, encrypted: it holds the server's private
	// key, which is never shown. At is when it was uploaded.
	Sealed string
	At     int64
	Done   bool
	Made   int // clients made
	Steps  bool
	Notes  []string // what is to be known before it is confirmed
}

// AllTaken reports whether all that can be taken over is chosen.
func (f *takeOverForm) AllTaken() bool {
	return !slices.ContainsFunc(f.Rows, func(r takeOverRow) bool { return !r.Take && !r.Known && r.Taken == nil })
}

// HasRouted reports whether there are networks behind the clients.
func (f *takeOverForm) HasRouted() bool {
	return slices.ContainsFunc(f.Rows, func(r takeOverRow) bool { return !r.Known && r.Taken == nil && len(r.Routed) > len(r.NoRoute) })
}

type takeOverRow struct {
	core.TakeOverPeer
	Take bool
	As   string
	Why  string // it cannot be taken over
}

// takeOverRow returns the row of a peer of the plan.
func (s *Server) takeOverRow(r *http.Request, peer core.TakeOverPeer, take bool, as string) takeOverRow {
	row := takeOverRow{TakeOverPeer: peer, Take: take && !peer.Known && peer.Taken == nil, As: as}
	if peer.Taken != nil {
		row.Why = s.notes(r, []core.Note{*peer.Taken})[0]
	}
	return row
}

// sealTakeOver and openTakeOver keep an uploaded file, with what the preview
// said of it, in the form that confirms it.
func (s *Server) sealTakeOver(f *core.TakeOverFile, aad string) (string, error) {
	shown, err := json.Marshal(core.TakeOverFile{ID: f.ID, NoRoute: f.NoRoute})
	if err != nil {
		return "", err
	}
	return s.svc.Box.Seal(slices.Concat(shown, []byte("\n"), f.Data), aad)
}

func (s *Server) openTakeOver(sealed, aad string) (*core.TakeOverFile, error) {
	b, err := s.svc.Box.Open(sealed, aad)
	if err != nil {
		return nil, err
	}
	shown, data, _ := bytes.Cut(b, []byte("\n"))
	f := &core.TakeOverFile{}
	if err := json.Unmarshal(shown, f); err != nil {
		return nil, err
	}
	f.Data = data
	return f, nil
}

// takeOverAAD binds an uploaded file to the account, session and time of the
// preview. The session had a recent sign-in then, which is enough to confirm
// what it was shown: that can take longer than one counts as recent.
func takeOverAAD(rc *reqCtx, at int64) string {
	return "takeover:" + rc.user.ID + ":" + rc.session.IDHash + ":" + strconv.FormatInt(at, 10)
}

func (s *Server) takeOverPage(w http.ResponseWriter, r *http.Request, status int, f *takeOverForm, errs []string) {
	f.MaxPeers = core.MaxTakeOverPeers
	if f.Plan != nil && !f.Done {
		f.Notes = s.notes(r, f.Plan.Warnings)
		groups, err := s.svc.Store.ListGroups(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		access := s.access(r)
		f.Groups = []groupChoice{{Name: s.i18n.T(getRC(r).lang, "client.no_group"), Restricted: restricts(access, "")}}
		for _, g := range groups {
			f.Groups = append(f.Groups, groupChoice{g.ID, g.Name, restricts(access, g.ID)})
		}
	}
	s.render(w, r, status, "takeover", &Page{Title: "takeover.title", Active: "settings", Data: f, Errors: errs})
}

func (s *Server) handleTakeOver(w http.ResponseWriter, r *http.Request) {
	// Ask for a recent sign-in before the file is chosen, not after.
	if !s.requireRecentAuth(w, r, "/settings/takeover") {
		return
	}
	s.takeOverPage(w, r, http.StatusOK, &takeOverForm{}, nil)
}

// notes translates what the core says about the configuration.
func (s *Server) notes(r *http.Request, list []core.Note) []string {
	lang := s.i18n.Resolve(getRC(r).user.Language, r)
	out := make([]string, 0, len(list))
	for _, n := range list {
		out = append(out, s.i18n.T(lang, n.Key, n.Args...))
	}
	return out
}

// handleTakeOverPreview shows what taking over the server in the uploaded
// configuration would do.
func (s *Server) handleTakeOverPreview(w http.ResponseWriter, r *http.Request) {
	if !s.requireRecentAuth(w, r, "/settings/takeover") {
		return
	}
	rc := getRC(r)
	lang := s.i18n.Resolve(rc.user.Language, r)
	pasted := r.PostFormValue("config")
	data, errs := importData(r, &pasted, func(key string, args ...any) string { return s.i18n.T(lang, key, args...) })
	if len(errs) == 0 && strings.TrimSpace(string(data)) == "" {
		errs = []string{"takeover.err_empty"}
	}
	if len(errs) > 0 {
		s.takeOverPage(w, r, http.StatusUnprocessableEntity, &takeOverForm{}, errs)
		return
	}
	file := &core.TakeOverFile{Data: data, ID: secure.RandomID()}
	p, err := s.svc.PlanTakeOver(r.Context(), file, false, adminAddrs(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(p.Problems) > 0 {
		s.takeOverPage(w, r, http.StatusUnprocessableEntity, &takeOverForm{}, s.notes(r, p.Problems))
		return
	}
	f := &takeOverForm{Plan: p, At: time.Now().Unix()}
	for _, peer := range p.Peers {
		// Later on, those that were deleted here are not to come back unseen.
		f.Rows = append(f.Rows, s.takeOverRow(r, peer, p.NewKey, peer.Name))
	}
	file.NoRoute = p.NoRoute()
	if f.Sealed, err = s.sealTakeOver(file, takeOverAAD(rc, f.At)); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.takeOverPage(w, r, http.StatusOK, f, nil)
}

// handleTakeOverPost takes over the server as it was shown.
func (s *Server) handleTakeOverPost(w http.ResponseWriter, r *http.Request) {
	ctx, rc := r.Context(), getRC(r)
	f := &takeOverForm{GroupID: r.PostFormValue("group_id"), Sealed: r.PostFormValue("config")}
	f.At, _ = strconv.ParseInt(r.PostFormValue("at"), 10, 64)
	file, err := s.openTakeOver(f.Sealed, takeOverAAD(rc, f.At))
	if age := time.Since(time.Unix(f.At, 0)); err != nil || age < 0 || age > takeOverTime {
		s.takeOverPage(w, r, http.StatusUnprocessableEntity, &takeOverForm{}, []string{"takeover.err_expired"})
		return
	}
	n, _ := strconv.Atoi(r.PostFormValue("peers"))
	if n < 0 || n > core.MaxTakeOverPeers {
		n = 0
	}
	var choices []core.TakeOverChoice
	for i := range n {
		choices = append(choices, core.TakeOverChoice{Take: r.PostFormValue(fmt.Sprintf("take_%d", i)) == "on", Name: r.PostFormValue(fmt.Sprintf("name_%d", i))})
	}
	p, clients, err := s.svc.TakeOver(ctx, file, choices, r.PostFormValue("keep_port") == "on", adminAddrs(r), f.GroupID, rc.user.ID)
	if errors.Is(err, core.ErrTakeOver) {
		errs := s.notes(r, p.Problems)
		if len(choices) != len(p.Peers) || p.Used { // no longer what was shown
			s.takeOverPage(w, r, http.StatusUnprocessableEntity, &takeOverForm{}, errs)
			return
		}
		f.Plan = p
		for i, peer := range p.Peers {
			f.Rows = append(f.Rows, s.takeOverRow(r, peer, choices[i].Take, choices[i].Name))
		}
		s.takeOverPage(w, r, http.StatusUnprocessableEntity, f, errs)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	group := s.groupNames(r)[f.GroupID]
	for _, c := range clients {
		s.audit(r, "client.created", c.Name, fmt.Sprintf("id=%s managed_key=false psk=%t takeover group=%s", c.ID, c.HasPSK(), auditText(group)))
	}
	if p.NewKey {
		d := &auditDetails{}
		d.text(fmt.Sprintf("public_key=%s clients=%d", p.PublicKey, len(clients)))
		d.fields(p.Before, p.After)
		s.auditAll(r, "settings.server_taken_over", "server", d)
	} else if len(clients) > 0 {
		s.audit(r, "clients.imported", fmt.Sprintf("%d clients", len(clients)), "takeover")
		if !slices.Equal(p.Before.RoutedNetworks, p.After.RoutedNetworks) {
			d := &auditDetails{}
			d.fields(p.Before, p.After)
			s.auditAll(r, "settings.updated", "server", d)
		}
	}
	f.Plan, f.Done, f.Made, f.Sealed = p, true, len(clients), ""
	// None were made: this was sent twice, and the answer to the first time
	// was not seen.
	f.Steps = p.NewKey || len(clients) == 0
	// It is stored, and tried again, whether or not it works now.
	var errs []string
	if err := s.svc.Sync(ctx); err != nil {
		errs = strings.Split(err.Error(), "\n")
	} else {
		errs = s.routeErrors(r)
	}
	s.takeOverPage(w, r, http.StatusOK, f, errs)
}
