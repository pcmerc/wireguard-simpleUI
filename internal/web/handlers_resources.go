package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// groupChoice is a group a form offers, or the clients without a group.
type groupChoice struct {
	ID, Name   string
	Restricted bool
}

// groupChoices returns the clients without a group and every group.
func (s *Server) groupChoices(r *http.Request, a *store.Access) ([]groupChoice, error) {
	groups, err := s.svc.Store.ListGroups(r.Context())
	if err != nil {
		return nil, err
	}
	out := []groupChoice{{Name: s.i18n.T(getRC(r).lang, "location.no_group"), Restricted: a.Restricted[""]}}
	for _, g := range groups {
		out = append(out, groupChoice{g.ID, g.Name, a.Restricted[g.ID]})
	}
	return out, nil
}

// restrictedGroups returns whether a group restricts its clients. When
// that cannot be read, it says so: a page must not show access as open.
func (s *Server) restrictedGroups(r *http.Request) func(id string) bool {
	a, err := s.svc.Store.ReadAccess(r.Context())
	if err != nil {
		s.log.Error("reading the access of the groups failed", "err", err)
		return func(string) bool { return true }
	}
	return func(id string) bool { return a.Restricted[a.PolicyGroup(id)] }
}

// resourceRow is a resource in the list.
type resourceRow struct {
	*store.Resource
	Groups []groupChoice
}

// accessForm is what a group's clients may reach, as a form shows it.
type accessForm struct {
	store.GroupAccess
	All []*store.Resource
	// Shown is the access as the form shows it (encodeShown), sent back
	// with it. The group form has it in its own.
	Shown string
}

func (s *Server) accessForm(r *http.Request, id string) (*accessForm, error) {
	a, err := s.svc.Store.GroupAccess(r.Context(), id)
	if err != nil {
		return nil, err
	}
	f := &accessForm{GroupAccess: a, Shown: encodeShown(a)}
	f.All, err = s.svc.Store.ListResources(r.Context())
	return f, err
}

// parseAccess reads the access part of a form.
func parseAccess(r *http.Request) store.GroupAccess {
	_ = r.ParseForm()
	return store.GroupAccess{Restricted: r.PostFormValue("restricted") == "on", Resources: r.PostForm["resources"]}
}

func (s *Server) resourcesPage(w http.ResponseWriter, r *http.Request, status int, none *accessForm, errs []string) {
	ctx := r.Context()
	access, err := s.svc.Store.ReadAccess(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	choices, err := s.groupChoices(r, access)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if none == nil {
		if none, err = s.accessForm(r, ""); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	var rows []resourceRow
	for _, res := range none.All {
		row := resourceRow{Resource: res}
		for _, g := range choices {
			if slices.Contains(access.Resources[g.ID], res.ID) {
				row.Groups = append(row.Groups, g)
			}
		}
		rows = append(rows, row)
	}
	s.render(w, r, status, "resources", &Page{Title: "resources.title", Active: "resources", Errors: errs,
		// Some groups are restricted, and clients without a group are not:
		// those are easily overlooked.
		Data: map[string]any{"Rows": rows, "None": none, "NoneOpen": len(access.Restricted) > 0 && !access.Restricted[""]}})
}

func (s *Server) handleResources(w http.ResponseWriter, r *http.Request) {
	s.resourcesPage(w, r, http.StatusOK, nil, nil)
}

// handleNoGroupAccess saves what clients without a group may reach.
func (s *Server) handleNoGroupAccess(w http.ResponseWriter, r *http.Request) {
	want := parseAccess(r)
	var shown store.GroupAccess
	if !decodeShown(r.PostFormValue("shown"), &shown) {
		s.resourcesPage(w, r, http.StatusUnprocessableEntity, nil, []string{"group.err_changed"})
		return
	}
	before, after, err := s.svc.UpdateNoGroupAccess(r.Context(), shown, want)
	if errs := validationErrs(err); errs != nil {
		f, ferr := s.accessForm(r, "")
		if ferr != nil {
			s.serverError(w, r, ferr)
			return
		}
		f.GroupAccess, f.Shown = want, r.PostFormValue("shown")
		s.resourcesPage(w, r, http.StatusUnprocessableEntity, f, errs)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &auditDetails{}
	s.accessDiff(r, d, before, after)
	s.auditAll(r, "group.access_updated", noGroupLabel, d)
	redirect(w, r, "/resources?flash=flash.access_saved")
}

// noGroupLabel names the clients without a group in the audit log.
const noGroupLabel = "(clients without a group)"

// resourceNames returns the names of the resources ids for the audit log.
func (s *Server) resourceNames(r *http.Request, ids []string) []string {
	byID := map[string]string{}
	all, err := s.svc.Store.ListResources(r.Context())
	if err != nil {
		s.log.Error("reading the names of the resources failed", "err", err)
	}
	for _, x := range all {
		byID[x.ID] = x.Name
	}
	return names(byID, ids)
}

// groupLabels names the groups ids in the audit log.
func (s *Server) groupLabels(r *http.Request, ids []string) []string {
	byID := map[string]string{"": noGroupLabel}
	groups, err := s.svc.Store.ListGroups(r.Context())
	if err != nil {
		s.log.Error("reading the names of the groups failed", "err", err)
	}
	for _, g := range groups {
		byID[g.ID] = g.Name
	}
	return names(byID, ids)
}

func accessState(a store.GroupAccess) string {
	if a.Restricted {
		return "restricted"
	}
	return "unrestricted"
}

// accessDetail adds the access of a group to d. The resources are listed
// also while they have no effect: they do once the group is restricted.
func (s *Server) accessDetail(r *http.Request, d *auditDetails, a store.GroupAccess) {
	d.text("clients " + accessState(a))
	d.list("resources", s.resourceNames(r, a.Resources))
}

// accessDiff adds a change of the access of a group to d.
func (s *Server) accessDiff(r *http.Request, d *auditDetails, before, after store.GroupAccess) {
	b, a := s.resourceNames(r, before.Resources), s.resourceNames(r, after.Resources)
	state := "clients " + accessState(after)
	if before.Restricted != after.Restricted {
		state = "clients " + accessState(before) + " -> " + accessState(after)
	}
	d.text(state)
	d.change("resources", b, a)
	if before.Restricted != after.Restricted {
		d.list("resources", a)
	}
}

// auditAll records one action in as many entries as its details need.
func (s *Server) auditAll(r *http.Request, action, target string, d *auditDetails) {
	for _, details := range d.entries() {
		s.audit(r, action, target, details)
	}
}

type resourceForm struct {
	IsNew bool
	ID    string
	F     store.ResourceFields
	All   []groupChoice
	// Shown is F as the form shows it (encodeShown), sent back with it.
	Shown string
}

func (s *Server) resourceFormPage(w http.ResponseWriter, r *http.Request, status int, f *resourceForm, errs []string) {
	access, err := s.svc.Store.ReadAccess(r.Context())
	if err == nil {
		f.All, err = s.groupChoices(r, access)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	title := "resource.edit"
	if f.IsNew {
		title = "resource.new"
	}
	s.render(w, r, status, "resource_form", &Page{Title: title, Active: "resources", Data: f, Errors: errs})
}

func parseResource(r *http.Request) store.ResourceFields {
	_ = r.ParseForm()
	return store.ResourceFields{Name: r.PostFormValue("name"), Description: r.PostFormValue("description"),
		Rules: r.PostFormValue("rules"), Groups: r.PostForm["groups"]}
}

func (s *Server) handleResourceNew(w http.ResponseWriter, r *http.Request) {
	s.resourceFormPage(w, r, http.StatusOK, &resourceForm{IsNew: true}, nil)
}

func (s *Server) handleResourceCreate(w http.ResponseWriter, r *http.Request) {
	want := parseResource(r)
	res, err := s.svc.CreateResource(r.Context(), want)
	if errs := validationErrs(err); errs != nil {
		s.resourceFormPage(w, r, http.StatusUnprocessableEntity, &resourceForm{IsNew: true, F: want}, errs)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.auditAll(r, "resource.created", res.Name, s.resourceDetail(r, res, want.Groups))
	redirect(w, r, "/resources?flash=flash.resource_saved")
}

func (s *Server) handleResourceEdit(w http.ResponseWriter, r *http.Request) {
	res, groups, err := s.svc.Store.GetResource(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	f := store.ResourceFormFields(res, groups)
	s.resourceFormPage(w, r, http.StatusOK, &resourceForm{ID: res.ID, F: f, Shown: encodeShown(f)}, nil)
}

var resourceFieldLabels = map[string]string{"name": "group.name", "description": "group.description", "rules": "resource.rules"}

func (s *Server) handleResourceUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f := &resourceForm{ID: id, F: parseResource(r), Shown: r.PostFormValue("shown")}
	var shown store.ResourceFields
	if !decodeShown(f.Shown, &shown) {
		s.resourceFormPage(w, r, http.StatusUnprocessableEntity, f, []string{"group.err_changed"})
		return
	}
	ch, err := s.svc.UpdateResource(r.Context(), id, shown, f.F)
	var ce *store.ChangedError
	errs := validationErrs(err)
	switch {
	case errors.As(err, &ce):
		// As on the group form.
		errs = []string{s.changedFields(r, "group.err_changed_fields", resourceFieldLabels, ce.Fields)}
		if cur, _, err := s.svc.Store.GetResource(r.Context(), id); err == nil {
			now := store.ResourceFormFields(cur, nil)
			shown.Refresh(now, ce.Fields)
			f.F.Refresh(now, ce.Fields)
			f.Shown = encodeShown(shown)
		}
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case err != nil && errs == nil:
		s.serverError(w, r, err)
		return
	}
	if len(errs) > 0 {
		s.resourceFormPage(w, r, http.StatusUnprocessableEntity, f, errs)
		return
	}
	s.auditAll(r, "resource.updated", ch.After.Name, s.resourceDiff(r, ch))
	redirect(w, r, "/resources?flash=flash.resource_saved")
}

// resourceDetail describes a resource for the audit log.
func (s *Server) resourceDetail(r *http.Request, res *store.Resource, groups []string) *auditDetails {
	d := &auditDetails{}
	d.list("groups", s.groupLabels(r, groups))
	d.list("rules", res.Rules)
	return d
}

// resourceDiff describes a change of a resource for the audit log.
func (s *Server) resourceDiff(r *http.Request, ch *core.ResourceChange) *auditDetails {
	d := &auditDetails{}
	if ch.Before.Name != ch.After.Name {
		d.text("name=" + ch.Before.Name + " -> " + ch.After.Name)
	}
	d.change("groups", s.groupLabels(r, ch.GroupsBefore), s.groupLabels(r, ch.GroupsAfter))
	d.change("rules", ch.Before.Rules, ch.After.Rules)
	if ch.Before.Description != ch.After.Description {
		d.text(fmt.Sprintf("description=%q -> %q", ch.Before.Description, ch.After.Description))
	}
	if d.cur == "" {
		d.text("no changes")
	}
	return d
}

func (s *Server) handleResourceDelete(w http.ResponseWriter, r *http.Request) {
	res, groups, err := s.svc.DeleteResource(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.auditAll(r, "resource.deleted", res.Name, s.resourceDetail(r, res, groups))
	redirect(w, r, "/resources?flash=flash.resource_deleted")
}
