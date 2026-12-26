package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/cluster"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// distributed serves h only on a main server: elsewhere there are no
// locations to manage.
func (s *Server) distributed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.svc.Distributed() {
			s.notFound(w, r)
			return
		}
		h(w, r)
	}
}

// locationRow is a location in the list, with its worker's state.
type locationRow struct {
	core.LocationInfo
	Online    bool
	HasStatus bool
	Status    core.LocationStatus
	// Current reports whether the worker runs the latest configuration.
	Current    bool
	Clients    int // clients it serves
	Connected  int
	GroupNames []string
	SyncErr    string // main server only
	LimitsErr  string // why the speed limits do not hold
	RouteErr   string // why networks behind clients have no route
}

// groupNames names the groups, and in lang the clients without one.
func (s *Server) groupNames(r *http.Request, lang string) map[string]string {
	names := map[string]string{"": s.i18n.T(lang, "location.no_group")}
	groups, _ := s.svc.Store.ListGroups(r.Context())
	for _, g := range groups {
		names[g.ID] = g.Name
	}
	return names
}

func (s *Server) locationRows(r *http.Request) ([]locationRow, error) {
	ctx := r.Context()
	locs, err := s.svc.Locations(ctx)
	if err != nil {
		return nil, err
	}
	names := s.groupNames(r, s.lang(r))
	now := time.Now()
	var out []locationRow
	for _, li := range locs {
		row := locationRow{LocationInfo: li}
		for _, g := range li.Groups {
			if n, ok := names[g]; ok {
				row.GroupNames = append(row.GroupNames, n)
			}
		}
		slices.Sort(row.GroupNames)
		var snap *core.Snapshot
		if li.Main {
			row.Online, row.HasStatus, row.Current = true, true, true
			if _, err := s.svc.Status(); err != nil {
				row.SyncErr = err.Error()
			}
			if err := s.svc.LimitsErr(); err != nil {
				row.LimitsErr = err.Error()
			}
			if err := s.svc.RouteErr(); err != nil {
				row.RouteErr = err.Error()
			}
			if snap, err = s.svc.MainSnapshot(ctx); err != nil {
				return nil, err
			}
		} else {
			row.Status, row.HasStatus = s.svc.LocationStatusOf(li.ID)
			row.LimitsErr = row.Status.LimitsError
			row.Online = row.HasStatus && row.Status.Online(now)
			if snap, err = s.svc.LocationSnapshot(ctx, li.Location); err != nil {
				return nil, err
			}
			row.Current = row.HasStatus && row.Status.Applied == snap.Hash()
			if row.HasStatus && !row.Current { // a worker before 0.9.0
				flat, _ := snap.Flat()
				row.Current = row.Status.Applied == flat.Hash()
			}
		}
		row.Clients = len(snap.Peers)
		stats := s.svc.LocationPeerStats(li.ID)
		for _, p := range snap.Peers {
			if st, ok := stats[p.PublicKey]; ok && wg.IsConnected(st, now) {
				row.Connected++
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func (s *Server) handleLocations(w http.ResponseWriter, r *http.Request) {
	rows, err := s.locationRows(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	addr, err := s.svc.ClusterAddress(r.Context())
	if err != nil && !errors.Is(err, core.ErrNoClusterAddress) {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "locations", &Page{Title: "locations.title", Active: "locations", Wide: true,
		Data: map[string]any{"Rows": rows, "Address": addr, "AddressMissing": err != nil}})
}

// locationForm is the form of a worker location or of the main server.
type locationForm struct {
	IsNew          bool
	Main           bool
	ID             string
	Name           string
	Enabled        bool
	S              core.LocationSettings
	Groups         []string
	AllGroups      []*store.Group
	OfflineHours   int
	Version        string // see core.LocationInfo.Version
	Defaults       core.Settings
	Implementation string
	// Joined worker, for an existing location.
	Location *store.Location
	Row      *locationRow
	// PendingUntil is when an unused join token expires.
	PendingUntil int64
	Token        string
	TokenExp     int64
	Address      string
}

func (s *Server) locationFormPage(w http.ResponseWriter, r *http.Request, status int, f *locationForm, errs []string) {
	var err error
	if f.AllGroups, err = s.svc.Store.ListGroups(r.Context()); err == nil {
		f.Defaults, err = s.svc.Settings(r.Context())
	}
	if err != nil {
		s.serverError(w, r, err) // saving a form without them would change who may use it
		return
	}
	f.Implementation = s.cfg.WireGuard.Implementation
	if l := f.Location; l != nil && l.JoinHash != "" && l.JoinExpires > time.Now().Unix() && f.Token == "" {
		f.PendingUntil = l.JoinExpires
	}
	if !f.IsNew {
		if rows, err := s.locationRows(r); err == nil {
			for i := range rows {
				if rows[i].ID == f.ID {
					f.Row = &rows[i]
				}
			}
		}
	}
	title := "location.edit"
	if f.IsNew {
		title = "location.new"
	}
	s.render(w, r, status, "location_form", &Page{Title: title, Active: "locations", Data: f, Errors: errs})
}

func (s *Server) handleLocationNew(w http.ResponseWriter, r *http.Request) {
	// Saving needs it. Asked for only then, what was entered would be lost.
	if !s.requireRecentAuth(w, r, "/locations/new") {
		return
	}
	st, err := s.svc.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// A new location is offered to nobody until it is assigned.
	s.locationFormPage(w, r, http.StatusOK, &locationForm{IsNew: true, Enabled: true, S: core.NewLocationSettings(st)}, nil)
}

// parseLocationForm reads the fields shared by both kinds of location.
func parseLocationForm(r *http.Request, f *locationForm) (errs []string) {
	_ = r.ParseForm()
	f.Version = r.PostFormValue("version")
	f.Name = r.PostFormValue("name")
	f.Enabled = r.PostFormValue("enabled") == "on"
	f.Groups = r.PostForm["groups"]
	if f.Main {
		f.OfflineHours = 0
		if n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("worker_offline_hours"))); err == nil {
			f.OfflineHours = n
		} else {
			errs = append(errs, "location.err_offline_hours")
		}
		return errs
	}
	num := func(name string) int {
		v := strings.TrimSpace(r.PostFormValue(name))
		if v == "" {
			return 0
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			errs = append(errs, name+" must be a number")
		}
		return n
	}
	f.S = core.LocationSettings{
		Endpoint:        r.PostFormValue("endpoint"),
		ListenPort:      num("listen_port"),
		DNS:             splitList(r.PostFormValue("dns")),
		AllowedIPs:      splitList(r.PostFormValue("allowed_ips")),
		MTU:             num("mtu"),
		FirewallBackend: r.PostFormValue("firewall_backend"),
		WANInterface:    strings.TrimSpace(r.PostFormValue("wan_interface")),
		NAT:             r.PostFormValue("nat") == "on",
		ClientIsolation: r.PostFormValue("client_isolation") == "on",
		OpenListenPort:  r.PostFormValue("open_listen_port") == "on",
	}
	return errs
}

// validationErrs returns the messages of a validation error, or nil for
// any other error.
func validationErrs(err error) []string {
	var ve *core.ValidationError
	if !errors.As(err, &ve) {
		return nil
	}
	var out []string
	for _, e := range ve.Errs {
		out = append(out, strings.Split(e, "\n")...)
	}
	return out
}

// notApplied reports whether err says that a change was stored, and has to
// be recorded, although it could not be applied yet.
func notApplied(err error) bool {
	var na *core.NotAppliedError
	return errors.As(err, &na)
}

// The settings of a location decide what its clients connect to, which DNS
// server they get and what they are kept apart from, as the settings of the
// server do: they need a recent sign-in too.
func (s *Server) handleLocationCreate(w http.ResponseWriter, r *http.Request) {
	if !s.requireRecentAuth(w, r, "/locations/new") {
		return
	}
	f := &locationForm{IsNew: true}
	errs := parseLocationForm(r, f)
	if len(errs) == 0 {
		l, err := s.svc.CreateLocation(r.Context(), f.Name, f.Enabled, f.S, f.Groups)
		saved := err == nil || notApplied(err)
		if saved {
			d := &auditDetails{}
			d.text(fmt.Sprintf("enabled=%t", f.Enabled))
			d.list("groups", s.auditGroups(r)(f.Groups))
			d.fields(core.LocationSettings{}, f.fields().Settings)
			s.auditAll(r, "location.created", l.Name, d)
		}
		if errs = validationErrs(err); err != nil && errs == nil {
			s.serverError(w, r, err)
			return
		}
		if saved {
			redirect(w, r, "/locations/"+l.ID+"?flash=flash.location_saved")
			return
		}
	}
	s.locationFormPage(w, r, http.StatusUnprocessableEntity, f, errs)
}

// loadLocationForm returns the form of location id, or false after a 404.
func (s *Server) loadLocationForm(w http.ResponseWriter, r *http.Request) (*locationForm, bool) {
	li, err := s.svc.Location(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil, false
	} else if err != nil {
		s.serverError(w, r, err)
		return nil, false
	}
	f := &locationForm{ID: li.ID, Main: li.Main, Name: li.Name, Enabled: li.Enabled, S: li.Settings, Groups: li.Groups, Location: li.Location, OfflineHours: li.OfflineHours}
	f.Version = li.Version()
	return f, true
}

func (s *Server) handleLocationEdit(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadLocationForm(w, r)
	if !ok {
		return
	}
	s.locationFormPage(w, r, http.StatusOK, f, nil)
}

func (s *Server) handleLocationUpdate(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadLocationForm(w, r)
	if !ok {
		return
	}
	if !s.requireRecentAuth(w, r, "/locations/"+f.ID) {
		return
	}
	before := *f
	errs := parseLocationForm(r, f)
	if len(errs) == 0 {
		var err error
		if f.Main {
			err = s.svc.SaveMainLocation(r.Context(), f.Version, f.Name, f.Enabled, f.Groups, f.OfflineHours)
		} else {
			err = s.svc.UpdateLocation(r.Context(), f.Location, f.Version, f.Name, f.Enabled, f.S, f.Groups)
		}
		saved := err == nil || notApplied(err)
		if saved {
			d := &auditDetails{}
			d.text(fmt.Sprintf("enabled=%t", f.Enabled))
			d.fields(before.fields(), f.fields())
			label := s.auditGroups(r)
			d.change("groups", label(before.Groups), label(f.Groups))
			s.auditAll(r, "location.updated", s.locationLabel(f), d)
		}
		if errs = validationErrs(err); err != nil && errs == nil {
			s.found(w, r, err) // it may have been deleted meanwhile
			return
		}
		if saved {
			redirect(w, r, "/locations/"+f.ID+"?flash=flash.location_saved")
			return
		}
	}
	s.locationFormPage(w, r, http.StatusUnprocessableEntity, f, errs)
}

// locationFields are the fields of the form of a location as the audit log
// names them.
type locationFields struct {
	Name         string                `json:"name"`
	Enabled      bool                  `json:"enabled"`
	OfflineHours int                   `json:"worker_offline_hours"`
	Settings     core.LocationSettings `json:"settings"`
}

func (f *locationForm) fields() locationFields {
	ls := f.S
	_ = ls.Validate() // as they are stored
	return locationFields{Name: strings.TrimSpace(f.Name), Enabled: f.Enabled, OfflineHours: f.OfflineHours, Settings: ls}
}

// auditGroups returns the namer of the groups of a location or an account.
func (s *Server) auditGroups(r *http.Request) func(ids []string) []string {
	return namer(func() map[string]string { return s.groupNames(r, i18n.Fallback) })
}

// locationLabel names a location in the audit log.
func (s *Server) locationLabel(f *locationForm) string {
	if f.Name != "" {
		return f.Name
	}
	return s.i18n.T(i18n.Fallback, "location.main")
}

// handleLocationToken creates a join token for a worker location. The
// worker that uses it receives the keys of the location's clients, so it
// needs a recent sign-in, and it is shown once.
func (s *Server) handleLocationToken(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadLocationForm(w, r)
	if !ok {
		return
	}
	if f.Main {
		s.notFound(w, r)
		return
	}
	if !s.requireRecentAuth(w, r, "/locations/"+f.ID) {
		return
	}
	addr, err := s.svc.ClusterAddress(r.Context())
	if errors.Is(err, core.ErrNoClusterAddress) {
		s.locationFormPage(w, r, http.StatusUnprocessableEntity, f, []string{"location.err_no_address"})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	secret, exp, err := s.svc.CreateJoinToken(r.Context(), f.Location)
	if !s.found(w, r, err) {
		return
	}
	token, err := cluster.EncodeToken(addr, secret, s.svc.ClusterCert)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "location.token_created", f.Name, "main="+addr+"; expires "+exp.UTC().Format(time.RFC3339))
	f.Token, f.TokenExp, f.Address = token, exp.Unix(), addr
	s.locationFormPage(w, r, http.StatusOK, f, nil)
}

func (s *Server) handleLocationDelete(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadLocationForm(w, r)
	if !ok {
		return
	}
	if f.Main {
		s.notFound(w, r)
		return
	}
	if !s.requireRecentAuth(w, r, "/locations/"+f.ID) {
		return
	}
	var we *core.WidenError
	err := s.svc.DeleteLocation(r.Context(), f.Location)
	if errors.As(err, &we) {
		msg := s.tr(r, "location.err_widen", strings.Join(we.Clients, ", "))
		s.locationFormPage(w, r, http.StatusConflict, f, []string{msg})
		return
	} else if err != nil && !notApplied(err) {
		s.found(w, r, err)
		return
	}
	s.audit(r, "location.deleted", f.Name, "")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/locations?flash=flash.location_deleted")
}
