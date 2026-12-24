package core

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const (
	// MaxResourceRules is the most rules one resource can have.
	MaxResourceRules = 64
	// maxFlatRules is the most rules a worker of an earlier version gets
	// for one client (see Snapshot.Flat).
	maxFlatRules = 1024
)

// parseRules parses stored rules. One that cannot be read allows nothing.
func parseRules(list []string) []firewall.Rule {
	out := make([]firewall.Rule, 0, len(list))
	for _, s := range list {
		if r, err := firewall.ParseRule(s); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func ruleStrings(rules []firewall.Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.String()
	}
	return out
}

// groupList returns what the resources of a group allow, simplified.
func (a *assignments) groupList(groupID string) []string {
	list, ok := a.groupLists[groupID]
	if !ok {
		var rules []firewall.Rule
		for _, id := range a.access.Resources[groupID] {
			if r := a.access.ByID[id]; r != nil {
				rules = append(rules, parseRules(r.Rules)...)
			}
		}
		list = ruleStrings(firewall.Simplify(rules))
		if a.groupLists == nil {
			a.groupLists = map[string][]string{}
		}
		a.groupLists[groupID] = list
	}
	return list
}

// reach returns whether a client is restricted, and to what: to the
// resources of its group when the group is restricted, to its own rules
// when it has a filter, and with both to what every one of the lists
// allows. An operator who may change a client's own rules can so never give
// it more than its group.
func (a *assignments) reach(c *store.Client) (restricted bool, within [][]string) {
	if group := a.access.PolicyGroup(c.GroupID); a.access.Restricted[group] {
		within = append(within, a.groupList(group))
	}
	if c.FilterEnabled {
		within = append(within, c.FilterRules)
	}
	return len(within) > 0, within
}

// ResourceReach is what a client can reach of one resource.
type ResourceReach struct {
	Name  string
	Rules []string
}

// Reach explains what a client can reach, and why.
type Reach struct {
	// Restricted: only what follows; otherwise everything.
	Restricted bool
	// Group: the client's group (or, for a client without one, the rule
	// for those clients) restricts it to Resources.
	Group     bool
	Resources []ResourceReach
	// Own: the client's own rules restrict it too. With Group, Resources
	// holds only what they allow as well.
	Own bool
	// Rules are its own rules, when the group does not restrict it.
	Rules []string
}

// ClientReach explains what a client can reach.
func (svc *Service) ClientReach(ctx context.Context, c *store.Client) (*Reach, error) {
	a, err := svc.assignments(ctx)
	if err != nil {
		return nil, err
	}
	group := a.access.PolicyGroup(c.GroupID)
	out := &Reach{Own: c.FilterEnabled, Group: a.access.Restricted[group]}
	out.Restricted, _ = a.reach(c)
	if !out.Group {
		out.Rules = c.FilterRules
		return out, nil
	}
	for _, id := range a.access.Resources[group] {
		r := a.access.ByID[id]
		if r == nil {
			continue
		}
		rules := parseRules(r.Rules)
		if c.FilterEnabled {
			rules, _ = firewall.Intersect(rules, parseRules(c.FilterRules), len(rules)*len(c.FilterRules))
			rules = firewall.Simplify(rules)
		}
		out.Resources = append(out.Resources, ResourceReach{Name: r.Name, Rules: ruleStrings(rules)})
	}
	slices.SortFunc(out.Resources, func(a, b ResourceReach) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// checkResource validates and normalizes the fields of a resource.
func checkResource(f *store.ResourceFields) error {
	v := &ValidationError{}
	var ok bool
	if f.Name, ok = CleanText(f.Name, 128); !ok || f.Name == "" {
		v.add("name is required (max 128 characters)")
	}
	if f.Description, ok = CleanText(f.Description, 500); !ok {
		v.add("description is too long")
	}
	var rules []string
	for line := range strings.Lines(f.Rules) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if len(rules) == MaxResourceRules {
			v.add("resource.err_rules")
			break
		}
		r, err := firewall.ParseRule(line)
		if err != nil {
			v.add("%v", err)
			continue
		}
		if s := r.String(); !slices.Contains(rules, s) {
			rules = append(rules, s)
		}
	}
	if len(rules) == 0 && len(v.Errs) == 0 {
		v.add("resource.err_no_rules")
	}
	f.Rules = strings.Join(rules, "\n")
	return v.err()
}

// resourceErr turns the store's errors for a resource or a group's access
// that cannot be saved as asked into validation errors.
func resourceErr(err error) error {
	switch {
	case errors.Is(err, store.ErrConflict):
		return &ValidationError{Errs: []string{"resource.err_name"}}
	case errors.Is(err, store.ErrTooManyResources):
		return &ValidationError{Errs: []string{"resource.err_many"}}
	}
	return accessErr(err)
}

// checkAccess validates the access part of a form.
func (svc *Service) checkAccess(ctx context.Context, a *store.GroupAccess) error {
	if a == nil {
		return nil
	}
	if a.SignInHours < 0 || a.SignInHours > store.MaxSignInHours {
		return &ValidationError{Errs: []string{"signin.err_hours"}}
	}
	return svc.checkBandwidth(ctx, a.ClientBandwidth, a.MemberBandwidth)
}

func accessErr(err error) error {
	switch {
	case errors.Is(err, store.ErrNoGroup):
		return &ValidationError{Errs: []string{"group does not exist"}}
	case errors.Is(err, store.ErrNoResource):
		return &ValidationError{Errs: []string{"resource.err_gone"}}
	case errors.Is(err, store.ErrTooManyRules):
		return &ValidationError{Errs: []string{"resource.err_group_rules"}}
	}
	return err
}

// CreateResource validates and creates a resource, and applies it.
func (svc *Service) CreateResource(ctx context.Context, f store.ResourceFields) (*store.Resource, error) {
	if err := checkResource(&f); err != nil {
		return nil, err
	}
	r := &store.Resource{Name: f.Name, Description: f.Description, Rules: strings.Split(f.Rules, "\n")}
	if err := svc.Store.CreateResource(ctx, r, f.Groups); err != nil {
		return nil, resourceErr(err)
	}
	_ = svc.Sync(ctx)
	return r, nil
}

// ResourceChange is a saved change of a resource and its groups.
type ResourceChange struct {
	Before, After             *store.Resource
	GroupsBefore, GroupsAfter []string
}

// ChangesReach reports whether UpdateResource with the same shown and want
// changes what clients can reach. It is false for fields that UpdateResource
// refuses.
func ChangesReach(shown, want store.ResourceFields) bool {
	return checkResource(&want) == nil && !shown.SameReach(want)
}

// UpdateResource validates and saves what changed from shown to want (see
// store.UpdateResourceForm), and applies it.
func (svc *Service) UpdateResource(ctx context.Context, id string, shown, want store.ResourceFields) (*ResourceChange, error) {
	if err := checkResource(&want); err != nil {
		return nil, err
	}
	var ch ResourceChange
	var err error
	ch.Before, ch.After, ch.GroupsBefore, ch.GroupsAfter, err = svc.Store.UpdateResourceForm(ctx, id, shown, want)
	if err != nil {
		return nil, resourceErr(err)
	}
	_ = svc.Sync(ctx)
	return &ch, nil
}

// DeleteResource removes a resource, and applies it. It returns the
// resource and the groups that could reach it.
func (svc *Service) DeleteResource(ctx context.Context, id string) (*store.Resource, []string, error) {
	r, groups, err := svc.Store.DeleteResource(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	_ = svc.Sync(ctx)
	return r, groups, nil
}

// CreateGroup creates a group with members and access.
func (svc *Service) CreateGroup(ctx context.Context, g *store.Group, members []string, access store.GroupAccess) error {
	if err := svc.checkAccess(ctx, &access); err != nil {
		return err
	}
	// A new group has no clients: there is nothing to apply.
	return accessErr(svc.Store.CreateGroupWithMembers(ctx, g, members, access))
}

// UpdateGroup saves the group form (see store.UpdateGroupForm), and
// applies the access of the group's clients.
func (svc *Service) UpdateGroup(ctx context.Context, id string, shown, want store.GroupFields) (*store.GroupSaved, error) {
	if err := svc.checkAccess(ctx, want.Access); err != nil {
		return nil, err
	}
	saved, err := svc.Store.UpdateGroupForm(ctx, id, shown, want)
	if err != nil {
		return nil, accessErr(err)
	}
	_ = svc.Sync(ctx)
	return saved, nil
}

// UpdateNoGroupAccess saves the access of the clients without a group (see
// store.UpdateGroupAccess), and applies it.
func (svc *Service) UpdateNoGroupAccess(ctx context.Context, shown, want store.GroupAccess) (before, after store.GroupAccess, err error) {
	if err := svc.checkAccess(ctx, &want); err != nil {
		return before, after, err
	}
	before, after, err = svc.Store.UpdateGroupAccess(ctx, "", shown, want)
	if err != nil {
		return before, after, accessErr(err)
	}
	_ = svc.Sync(ctx)
	return before, after, nil
}
