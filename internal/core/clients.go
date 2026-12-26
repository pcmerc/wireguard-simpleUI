package core

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func aadPrivate(id string) string { return "client:" + id + ":private_key" }
func aadPSK(id string) string     { return "client:" + id + ":preshared_key" }

// ValidationError carries user-facing field errors.
type ValidationError struct{ Errs []string }

func (v *ValidationError) Error() string { return strings.Join(v.Errs, "; ") }

func (v *ValidationError) add(format string, a ...any) {
	v.Errs = append(v.Errs, fmt.Sprintf(format, a...))
}

func (v *ValidationError) err() error {
	if len(v.Errs) == 0 {
		return nil
	}
	return v
}

// CleanText validates a single line of free text: no control characters,
// something to see, bounded length. It returns the trimmed value, without the
// characters that make it look like another: invisible ones, and those that
// change the direction of the text.
func CleanText(s string, max int) (string, bool) {
	if !utf8.ValidString(s) {
		return s, false
	}
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) && r != '\u200c' && r != '\u200d' { // joiners, which some scripts and emoji need
			return -1
		}
		return r
	}, s))
	if utf8.RuneCountInString(s) > max {
		return s, false
	}
	blank := true
	for _, r := range s {
		switch r {
		case '\u200c', '\u200d', '\u115f', '\u1160', '\u2800', '\u3164', '\uffa0': // these show nothing by themselves
			continue
		}
		if unicode.IsControl(r) {
			return s, false
		}
		blank = blank && unicode.IsSpace(r)
	}
	return s, s == "" || !blank
}

// CleanMultiline validates multi-line free text.
func CleanMultiline(s string, max int) (string, bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return s, false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return s, false
		}
	}
	return s, true
}

// ValidEmail reports whether s is a plain email address.
func ValidEmail(s string) bool {
	if s == "" || len(s) > 254 {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && a.Name == ""
}

// ClientInput is the validated user input for creating or updating a client.
// Fields the caller is not authorized to change must be filled from the
// existing record by the caller (the web layer enforces RBAC).
type ClientInput struct {
	Name          string
	Email         string
	Notes         string
	Enabled       bool
	Addresses     []string // empty: allocate automatically
	AllowedIPs    []string // empty: server default
	RoutedIPs     []string
	DNS           []string // empty: server default
	MTU           int64
	Keepalive     int64 // -1: server default
	FilterEnabled bool
	FilterRules   []string
	GroupID       string
	OwnerID       string
	ExpiresAt     int64
	// SignInExempt serves the client without its owner's sign-in.
	SignInExempt bool
	// KeepWithoutOwner and KeepUnused: see store.Client.
	KeepWithoutOwner bool
	KeepUnused       bool
	Bandwidth        store.OwnBandwidth
	// Locations narrows the client to some of its group's locations (none:
	// all of them). Only applied with SetLocations.
	Locations    []string `json:",omitempty"`
	SetLocations bool     `json:"-"`
	// MaySee tells which clients an error may name the networks of (nil:
	// all of them).
	MaySee func(*store.Client) bool `json:"-"`
	// Version is ClientVersion of the client as the form showed it; an
	// update is refused when the client changed since.
	Version string `json:"-"`

	// Creation only
	PublicKey    string // device-held key; empty generates a key pair
	DeviceKey    bool   // without a PublicKey: the device makes its key later, through a setup link
	PresharedKey bool
	// OwnerLimit, when set, is the most clients OwnerID may own (negative:
	// no limit). It is counted in the transaction that creates the client,
	// so creations at the same moment cannot pass it together
	// (store.ErrQuota).
	OwnerLimit *int64 `json:"-"`
}

// normalize validates fields that do not depend on other clients.
func (in *ClientInput) normalize(v *ValidationError) {
	var ok bool
	if in.Name, ok = CleanText(in.Name, 64); !ok || in.Name == "" {
		v.add("name is required (max 64 characters, no control characters)")
	}
	if in.Email, ok = NormalizeEmail(in.Email); !ok {
		v.add("email address is invalid")
	}
	if in.Notes, ok = CleanMultiline(in.Notes, 1000); !ok {
		v.add("notes are too long (max 1000 characters)")
	}
	clean := func(list []string, what string) []string {
		var out []string
		for _, s := range list {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		if len(out) > 64 {
			v.add("too many %s entries", what)
		}
		return out
	}
	in.Addresses = clean(in.Addresses, "address")
	in.AllowedIPs = clean(in.AllowedIPs, "allowed IPs")
	in.RoutedIPs = clean(in.RoutedIPs, "routed network")
	in.DNS = clean(in.DNS, "DNS")
	in.FilterRules = clean(in.FilterRules, "firewall rule")

	if ps, err := wg.ParsePrefixes(in.AllowedIPs); err != nil {
		v.add("allowed IPs: %v", err)
	} else {
		in.AllowedIPs = wg.MaskedStrings(ps)
	}
	if ps, err := wg.ParsePrefixes(in.RoutedIPs); err != nil {
		v.add("routed networks: %v", err)
	} else {
		in.RoutedIPs = wg.MaskedStrings(ps)
	}
	for _, d := range in.DNS {
		if !wg.ValidDNS(d) {
			v.add("invalid DNS entry %q", d)
		}
	}
	if in.MTU != 0 && (in.MTU < 1280 || in.MTU > 9000) {
		v.add("MTU must be empty or between 1280 and 9000")
	}
	if in.Keepalive < -1 || in.Keepalive > 65535 {
		v.add("persistent keepalive must be between 0 and 65535")
	}
	var rules []string
	for _, r := range in.FilterRules {
		rule, err := firewall.ParseRule(r)
		if err != nil {
			v.add("%v", err)
			continue
		}
		rules = append(rules, rule.String())
	}
	in.FilterRules = rules
	if in.ExpiresAt < 0 { // not never
		v.add("expiry date is invalid")
	}
}

// place returns what completes c, a new client or one as it was loaded, with
// in at the moment it is stored, when no server that uses the database can
// change the settings or another client. Its addresses are chosen then. What
// is wrong is added to v, by checks too, and then nothing is stored.
func (svc *Service) place(c *store.Client, in ClientInput, v *ValidationError, checks func(s *Settings)) store.Place {
	was, before := *c, slices.Clip(v.Errs)
	return func(all []*store.Client, setting func(string) (string, bool, error)) error {
		raw, had, err := setting(settingsKey)
		if err != nil {
			return err
		}
		s, err := decodeSettings(svc.Cfg, raw, had)
		if err != nil {
			return err
		}
		in := in
		*c, v.Errs = was, before
		s.checkBandwidth(v, in.Bandwidth.Bandwidth)
		checkNetwork(&s, &in, all, c.ID, v)
		apply(c, &in)
		checks(&s)
		return v.err()
	}
}

// checkNetwork validates addresses and routed networks against the server
// networks and every other client. excludeID is the client being updated.
func checkNetwork(s *Settings, in *ClientInput, clients []*store.Client, excludeID string, v *ValidationError) {
	nets := s.ServerNetworks()
	used := map[netip.Addr]bool{}
	for _, n := range nets {
		used[n.Addr()] = true
	}
	var seen, hidden []netip.Prefix // what the others have
	for _, c := range clients {
		if c.ID == excludeID {
			continue
		}
		ps, _ := wg.ParsePrefixes(c.Addresses)
		for _, p := range ps {
			used[p.Addr()] = true
		}
		rs, _ := wg.ParsePrefixes(c.RoutedIPs)
		if in.MaySee == nil || in.MaySee(c) {
			seen = append(append(seen, rs...), ps...)
		} else {
			hidden = append(append(hidden, rs...), ps...)
		}
	}

	if len(in.Addresses) == 0 {
		ps, err := wg.Allocate(nets, used)
		if err != nil {
			v.add("%v", err)
			return
		}
		in.Addresses = wg.Strings(ps)
	} else {
		ps, err := wg.ParsePrefixes(in.Addresses)
		if err != nil {
			v.add("addresses: %v", err)
			return
		}
		fams := map[bool]bool{}
		for _, p := range ps {
			if p.Bits() != p.Addr().BitLen() {
				v.add("client address %s must be a single host (/32 or /128); use routed networks for subnets", p)
				continue
			}
			if !wg.ContainedIn(p, nets) {
				v.add("address %s is outside the server networks", p)
			}
			if used[p.Addr()] {
				v.add("address %s is already in use", p.Addr())
			}
			if fams[p.Addr().Is4()] {
				v.add("only one address per IP family is allowed")
			}
			fams[p.Addr().Is4()] = true
		}
		in.Addresses = wg.Strings(ps)
	}
	routed, _ := wg.ParsePrefixes(in.RoutedIPs)
	for _, r := range routed {
		for _, n := range nets {
			if r.Masked().Overlaps(n.Masked()) {
				v.add("routed network %s overlaps the VPN network %s", r, n.Masked())
			}
		}
	}
	if a, b, ok := wg.Overlaps(routed, seen); ok {
		v.add("routed network %s overlaps %s used by another client", a, b)
	} else if a, _, ok := wg.Overlaps(routed, hidden); ok {
		v.add("routed network %s overlaps a network used by another client", a)
	}
}

// CreateClient validates input and creates a client. It returns the client
// and, for generated key pairs, nothing secret (keys are stored sealed).
func (svc *Service) CreateClient(ctx context.Context, in ClientInput, createdBy string) (*store.Client, error) {
	c, err := svc.CreateClientNoSync(ctx, in, createdBy)
	if err != nil {
		return nil, err
	}
	_ = svc.Sync(ctx)
	return c, nil
}

// CreateClientNoSync is CreateClient without applying the change to the
// interface and firewall. Callers creating many clients call Sync once at
// the end. Until then the new peers are absent from the interface, so they
// have no access at all (the firewall stays closed for them). Both return
// store.ErrQuota, creating nothing, when the owner already has
// in.OwnerLimit clients.
func (svc *Service) CreateClientNoSync(ctx context.Context, in ClientInput, createdBy string) (*store.Client, error) {
	v := &ValidationError{}
	in.normalize(v)
	s, err := svc.Settings(ctx)
	if err != nil {
		return nil, err
	}
	c := &store.Client{ID: secure.RandomID()}
	in.PublicKey = strings.TrimSpace(in.PublicKey)
	if in.PublicKey != "" {
		if !wg.ValidKey(in.PublicKey) {
			v.add("public key is not a valid WireGuard key")
		}
		c.HandedAt = svc.handedAt(ctx, c, in.PublicKey, in.GroupID)
		c.PublicKey = in.PublicKey
	} else {
		kp, err := wg.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		c.PublicKey = kp.Public
		// Until the device made its key, the client has one whose private
		// half is forgotten here: nobody can connect with it.
		c.KeyPending = in.DeviceKey || s.DeviceKeysOnly
		if c.KeyPending {
			kp.Private = ""
		} else if c.PrivateKey, err = svc.Box.SealString(kp.Private, aadPrivate(c.ID)); err != nil {
			return nil, err
		}
	}
	if c.PublicKey == mustServerPub(ctx, svc) {
		v.add("public key must differ from the server key")
	}
	if in.PresharedKey {
		if c.PresharedKey, err = svc.Box.SealString(wg.GeneratePresharedKey(), aadPSK(c.ID)); err != nil {
			return nil, err
		}
	}
	locs, err := svc.checkClientLocations(ctx, &in, v)
	if err != nil {
		return nil, err
	}
	c.CreatedBy = createdBy
	place := svc.place(c, in, v, func(s *Settings) {
		if c.PrivateKey != "" && s.DeviceKeysOnly { // turned on meanwhile
			c.PrivateKey, c.KeyPending = "", true
		}
	})
	// The client and its locations are written in one transaction: never
	// with all of its group's locations for a moment.
	limit := int64(-1)
	if in.OwnerLimit != nil {
		limit = *in.OwnerLimit
	}
	err = svc.oneByOne(func() error { return svc.Store.PlaceClient(ctx, c, limit, place, locs...) })
	if err != nil {
		return nil, saveErr(err)
	}
	return c, nil
}

// oneByOne runs save after or before what else changes clients. The web server
// goes on after a panic, so the lock does not outlive one: nobody could be
// disconnected any more.
func (svc *Service) oneByOne(save func() error) error {
	svc.syncMu.Lock()
	defer svc.syncMu.Unlock()
	return save()
}

// saveErr turns the store's errors for a client that cannot be saved as
// asked into validation errors: a key in use, or a group or location that
// was removed meanwhile.
func saveErr(err error) error {
	switch {
	case errors.Is(err, store.ErrConflict):
		return &ValidationError{Errs: []string{"this public key is already registered"}}
	case errors.Is(err, store.ErrNoGroup):
		return &ValidationError{Errs: []string{"group does not exist"}}
	case errors.Is(err, store.ErrNoOwner):
		return &ValidationError{Errs: []string{"owner does not exist"}}
	case errors.Is(err, store.ErrNoLocation):
		return &ValidationError{Errs: []string{"unknown location"}}
	case errors.Is(err, store.ErrChanged):
		return &ValidationError{Errs: []string{"client.err_changed"}}
	}
	return err
}

// checkClientLocations validates the locations of in, when it sets them.
func (svc *Service) checkClientLocations(ctx context.Context, in *ClientInput, v *ValidationError) ([]string, error) {
	if !in.SetLocations {
		return nil, nil
	}
	ids, err := svc.checkLocationIDs(ctx, in.Locations)
	if ve := new(ValidationError); errors.As(err, &ve) {
		v.Errs = append(v.Errs, ve.Errs...)
		return nil, nil
	}
	return ids, err
}

func mustServerPub(ctx context.Context, svc *Service) string {
	k, _ := svc.ServerPublicKey(ctx)
	return k
}

func apply(c *store.Client, in *ClientInput) {
	c.Name, c.Email, c.Notes, c.Enabled = in.Name, in.Email, in.Notes, in.Enabled
	c.Addresses, c.AllowedIPs, c.RoutedIPs, c.DNS = in.Addresses, in.AllowedIPs, in.RoutedIPs, in.DNS
	c.MTU, c.Keepalive = in.MTU, in.Keepalive
	c.FilterEnabled, c.FilterRules = in.FilterEnabled, in.FilterRules
	c.GroupID, c.OwnerID, c.ExpiresAt = in.GroupID, in.OwnerID, in.ExpiresAt
	c.SignInExempt, c.KeepWithoutOwner, c.KeepUnused = in.SignInExempt, in.KeepWithoutOwner, in.KeepUnused
	c.Bandwidth = in.Bandwidth
}

// InputFromClient returns the editable fields of an existing client.
func InputFromClient(c *store.Client) ClientInput {
	return ClientInput{
		Name: c.Name, Email: c.Email, Notes: c.Notes, Enabled: c.Enabled,
		Addresses: c.Addresses, AllowedIPs: c.AllowedIPs, RoutedIPs: c.RoutedIPs, DNS: c.DNS,
		MTU: c.MTU, Keepalive: c.Keepalive, FilterEnabled: c.FilterEnabled, FilterRules: c.FilterRules,
		GroupID: c.GroupID, OwnerID: c.OwnerID, ExpiresAt: c.ExpiresAt,
		SignInExempt: c.SignInExempt, KeepWithoutOwner: c.KeepWithoutOwner, KeepUnused: c.KeepUnused, Bandwidth: c.Bandwidth,
	}
}

// UpdateClient validates input and updates the client.
func (svc *Service) UpdateClient(ctx context.Context, c *store.Client, in ClientInput) error {
	v := &ValidationError{}
	in.normalize(v)
	locs, err := svc.checkClientLocations(ctx, &in, v)
	if err != nil {
		return err
	}
	prev := *c
	place := svc.place(c, in, v, func(*Settings) {
		// Re-enabling an expired client requires moving the expiry forward.
		if c.Enabled && c.Expired(time.Now()) {
			v.add("the expiry date is in the past; change it to enable the client")
		}
	})
	// The fields the input leaves as they were are written back too, so
	// the store refuses the update when the client changed since the form
	// showed it, rather than undo that change.
	err = store.ErrChanged
	if in.Version != "" {
		err = svc.oneByOne(func() error {
			return svc.Store.UpdatePlacedClient(ctx, c, in.Version, place, in.SetLocations, locs)
		})
	}
	if err != nil {
		*c = prev
		return saveErr(err)
	}
	if c.OwnerID != prev.OwnerID {
		svc.history.stale.Store(true)
	}
	_ = svc.Sync(ctx)
	return nil
}

// retryMoved applies op to c. When c was moved since it was loaded (its
// group or owner changed) and may allows the change on the client as it
// is now, it applies op once more to that; with may nil it never does.
func (svc *Service) retryMoved(ctx context.Context, c *store.Client, may func(*store.Client) bool, op func(*store.Client) error) error {
	err := op(c)
	if !errors.Is(err, store.ErrChanged) || may == nil {
		return err
	}
	cur, gerr := svc.Store.GetClient(ctx, c.ID)
	if gerr != nil {
		return gerr // store.ErrNotFound when it was deleted
	}
	if !may(cur) {
		return store.ErrChanged
	}
	return op(cur)
}

// SetClientsEnabled enables or disables clients, re-syncs once, and returns
// those it changed, also with an error that ended it early. A client that
// was deleted since it was loaded is left as it is, and so is one whose
// group or owner changed unless may (nil for none) allows the change on it
// as it is now; the result is store.ErrChanged (or store.ErrNotFound) when
// that happened to any, after the others changed. may is also asked before
// each client changes, and one it refuses is left as it is too.
func (svc *Service) SetClientsEnabled(ctx context.Context, clients []*store.Client, enabled bool, may func(*store.Client) bool) (changed []*store.Client, err error) {
	t := time.Now()
	var skipped error
	for _, c := range clients {
		if enabled && c.Expired(t) {
			continue // must extend expiry first
		}
		if may != nil && !may(c) {
			skipped = store.ErrChanged
			continue
		}
		err := svc.retryMoved(ctx, c, may, func(c *store.Client) error {
			if enabled && c.Expired(t) {
				return store.ErrChanged
			}
			return svc.Store.SetClientEnabled(ctx, c, enabled)
		})
		switch {
		case errors.Is(err, store.ErrChanged) || errors.Is(err, store.ErrNotFound):
			skipped = err
		case err != nil:
			_ = svc.Sync(ctx)
			return changed, err
		default:
			c.Enabled = enabled
			changed = append(changed, c)
		}
	}
	if err := svc.Sync(ctx); err != nil {
		return changed, err
	}
	return changed, skipped
}

// DeleteClients removes clients, re-syncs once, and returns those it
// deleted, also with an error that ended it early. A client whose group or
// owner changed since it was loaded is left as it is unless may (nil for
// none) allows deleting it as it is now; the result is store.ErrChanged
// when that happened to any, after the others were deleted. Clients
// deleted meanwhile are no error. may is also asked before each client is
// deleted, and one it refuses is left as it is too.
func (svc *Service) DeleteClients(ctx context.Context, clients []*store.Client, may func(*store.Client) bool) (deleted []*store.Client, err error) {
	var skipped error
	for _, c := range clients {
		if may != nil && !may(c) {
			skipped = store.ErrChanged
			continue
		}
		err := svc.retryMoved(ctx, c, may, func(c *store.Client) error { return svc.Store.DeleteClient(ctx, c) })
		switch {
		case errors.Is(err, store.ErrChanged):
			skipped = err
		case err != nil && !errors.Is(err, store.ErrNotFound):
			_ = svc.Sync(ctx)
			return deleted, err
		case err == nil:
			deleted = append(deleted, c)
		}
	}
	if err := svc.Sync(ctx); err != nil {
		return deleted, err
	}
	return deleted, skipped
}

// ErrDeviceKeysOnly is returned when a private key would be stored while the
// settings keep them off the server.
var ErrDeviceKeysOnly = errors.New("private keys are made and kept on the devices")

// RotateKeys generates a new managed key pair (or registers a new device
// public key when newPublic is set). Existing one-time links are revoked
// with the change.
func (svc *Service) RotateKeys(ctx context.Context, c *store.Client, newPublic string) error {
	newPublic = strings.TrimSpace(newPublic)
	prev := *c
	if newPublic != "" {
		if !wg.ValidKey(newPublic) {
			return &ValidationError{Errs: []string{"public key is not a valid WireGuard key"}}
		}
		if newPublic == mustServerPub(ctx, svc) {
			return &ValidationError{Errs: []string{"public key must differ from the server key"}}
		}
		c.HandedAt = svc.handedAt(ctx, c, newPublic, c.GroupID)
		c.PublicKey, c.PrivateKey = newPublic, ""
	} else {
		kp, err := wg.GenerateKeyPair()
		if err != nil {
			return err
		}
		sealed, err := svc.Box.SealString(kp.Private, aadPrivate(c.ID))
		if err != nil {
			return err
		}
		c.PublicKey, c.PrivateKey, c.HandedAt = kp.Public, sealed, 0
	}
	if err := svc.storeKeys(ctx, c); err != nil {
		*c = prev
		if errors.Is(err, store.ErrChanged) {
			return err
		}
		return saveErr(err)
	}
	c.KeyPending = false
	return svc.apply(ctx)
}

// handedAt returns the HandedAt of the client c, which is in the group group,
// with the key public. What the statistics know of a key can be someone else's: the client's last
// owner's, also when it has another key for a moment or is made anew.
func (svc *Service) handedAt(ctx context.Context, c *store.Client, public, group string) int64 {
	switch {
	case public == c.PublicKey:
		return c.HandedAt
	case svc.keySeen(ctx, public, group):
		return time.Now().Unix()
	}
	return 0
}

// SetupAgain is for how long after a setup link was used the device that
// used it gets its configuration again: the answer can be lost, and only
// that device has the key.
const SetupAgain = 15 * time.Minute

// setupGrace is how long the old key of a client keeps working once its
// device was set up. A device that is connected with it receives the answer
// through that connection. Tests change it.
var setupGrace = 5 * time.Second

// SetupClient uses up the setup link l to c and registers public, whose
// private half stays on the device, as its key. It returns the client's
// configurations at all its locations, with a placeholder for the private
// key, and false when the link no longer works. Asked again with the same
// key within SetupAgain it returns them again. Without any location it
// returns no configuration, and the link keeps working. The change is
// applied setupGrace later, by applySetups.
func (svc *Service) SetupClient(ctx context.Context, l *store.OneTimeLink, c *store.Client, public, ip string) ([]LocationConfig, bool, error) {
	// Not a key that was made here either: others may know its private half.
	if !wg.ValidKey(public) || public == mustServerPub(ctx, svc) || public == c.PublicKey && (c.Managed() || c.KeyPending) {
		return nil, false, &ValidationError{Errs: []string{"public key is not a valid WireGuard key"}}
	}
	done := false
	if l.UsedAt == 0 {
		// A configuration that cannot be made must not cost the link.
		configs, err := svc.ClientConfigs(ctx, c)
		if err != nil || len(configs) == 0 {
			return nil, true, err
		}
		details := "the device made its own key"
		if c.Managed() {
			details += "; the private key stored here was deleted"
		}
		e := auditEntry(nil, ip, "otl.setup", c.Name, details)
		as := *c
		as.HandedAt = svc.handedAt(ctx, c, public, c.GroupID)
		done, err = svc.Store.SetupClient(ctx, l.TokenHash, time.Now().Unix(), &as, public, e)
		if done || err != nil {
			svc.setups.set() // also after an error: it may have been done all the same
		}
		if err != nil {
			return nil, false, saveErr(err)
		}
		if done {
			svc.logAudit(e)
		}
	}
	if !done {
		now := time.Now()
		e := auditEntry(nil, ip, "otl.setup", c.Name, "the device asked for its configuration again")
		same, err := svc.Store.RepeatSetup(ctx, l.TokenHash, now.Unix(), now.Add(-SetupAgain).Unix(), c.ID, public, e)
		if err != nil || !same {
			return nil, false, err
		}
		svc.setups.set() // the first request may have ended before it did
		svc.logAudit(e)
	}
	// As the client is now: it can have been changed since it was read.
	cur, err := svc.Store.GetClient(ctx, c.ID)
	if errors.Is(err, store.ErrNotFound) || err == nil && cur.PublicKey != public {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	configs, err := svc.ClientConfigs(ctx, cur)
	return configs, true, err
}

// syncSetups applies the keys that were registered so far, unless they are
// already.
func (svc *Service) syncSetups(ctx context.Context) {
	n := svc.setups.n.Load()
	if n != svc.setups.done.Load() && svc.Sync(ctx) == nil {
		svc.setups.done.Store(n)
	}
}

// signal tells one receiver that something is to be done.
type signal struct {
	once sync.Once
	c    chan struct{}
	n    atomic.Int64 // how often it was set
	done atomic.Int64 // n when what was to be done then was done
}

func (s *signal) wait() chan struct{} {
	s.once.Do(func() { s.c = make(chan struct{}, 1) })
	return s.c
}

func (s *signal) set() {
	s.n.Add(1)
	select {
	case s.wait() <- struct{}{}:
	default: // the receiver has not seen the last one yet
	}
}

// applySetups applies the changes of SetupClient, each after grace.
func (svc *Service) applySetups(ctx context.Context, grace time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-svc.setups.wait():
		}
		select {
		case <-ctx.Done():
			return // Shutdown applies it
		case <-time.After(grace):
		}
		svc.syncSetups(ctx)
	}
}

// storeKeys stores the keys of c, and only them: the rest of c may be older
// than what is stored.
func (svc *Service) storeKeys(ctx context.Context, c *store.Client) error {
	svc.syncMu.Lock() // the setting cannot change meanwhile
	defer svc.syncMu.Unlock()
	if c.PrivateKey != "" {
		if s, err := svc.Settings(ctx); err != nil {
			return err
		} else if s.DeviceKeysOnly {
			return ErrDeviceKeysOnly
		}
	}
	return svc.Store.SetClientKeys(ctx, c, c.PublicKey, c.PrivateKey)
}

// SetPresharedKey adds/rotates (enable=true) or removes the PSK. Existing
// one-time links are revoked with the change.
func (svc *Service) SetPresharedKey(ctx context.Context, c *store.Client, enable bool) error {
	if enable {
		sealed, err := svc.Box.SealString(wg.GeneratePresharedKey(), aadPSK(c.ID))
		if err != nil {
			return err
		}
		c.PresharedKey = sealed
	} else {
		c.PresharedKey = ""
	}
	if err := svc.Store.SetClientPresharedKey(ctx, c, c.PresharedKey); err != nil {
		if errors.Is(err, store.ErrChanged) {
			return err
		}
		return saveErr(err)
	}
	return svc.apply(ctx)
}

// ClientConfig renders the wg-quick configuration of c. When the private key
// is device-held a template with a placeholder is returned.
func (svc *Service) ClientConfig(ctx context.Context, c *store.Client, loc string) (string, error) {
	s, err := svc.Settings(ctx)
	if err != nil {
		return "", err
	}
	li, err := svc.clientLocation(ctx, c, loc)
	if err != nil {
		return "", err
	}
	cc := wg.ClientConfig{
		Endpoint:            li.Endpoint,
		MTU:                 s.MTU,
		DNS:                 s.DNS,
		PersistentKeepalive: s.PersistentKeepalive,
	}
	allowed := s.AllowedIPs
	amnezia := svc.Cfg.WireGuard.Implementation == "amneziawg"
	if li.Main {
		if cc.ServerPublicKey, err = svc.ServerPublicKey(ctx); err != nil {
			return "", err
		}
	} else {
		cc.ServerPublicKey = li.Location.PublicKey
		amnezia = li.Location.Implementation == "amneziawg"
		if li.Settings.MTU > 0 {
			cc.MTU = li.Settings.MTU
		}
		if len(li.Settings.DNS) > 0 {
			cc.DNS = li.Settings.DNS
		}
		if len(li.Settings.AllowedIPs) > 0 {
			allowed = li.Settings.AllowedIPs
		}
	}
	if c.PrivateKey != "" {
		if cc.PrivateKey, err = svc.Box.OpenString(c.PrivateKey, aadPrivate(c.ID)); err != nil {
			return "", err
		}
	}
	if cc.PresharedKey, err = svc.locationPSK(c, li.ID); err != nil {
		return "", err
	}
	if cc.Addresses, err = wg.ParsePrefixes(c.Addresses); err != nil {
		return "", err
	}
	if len(c.AllowedIPs) > 0 {
		allowed = c.AllowedIPs
	}
	if cc.AllowedIPs, err = wg.ParsePrefixes(allowed); err != nil {
		return "", err
	}
	if len(c.DNS) > 0 {
		cc.DNS = c.DNS
	}
	if c.MTU > 0 {
		cc.MTU = int(c.MTU)
	}
	if c.Keepalive >= 0 {
		cc.PersistentKeepalive = int(c.Keepalive)
	}
	if amnezia && s.Amnezia.Enabled() {
		a := s.Amnezia
		cc.Amnezia = &a
	}
	return cc.Render()
}

// ConfigFilename returns a safe download filename for a client.
func ConfigFilename(c *store.Client) string {
	var b strings.Builder
	for _, r := range c.Name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteRune('_')
		}
		if b.Len() >= 15 { // wg-quick interface names are limited to 15 chars
			break
		}
	}
	name := b.String()
	if name == "" {
		name = "wg-client"
	}
	return name + ".conf"
}

// ConfigFilenameAt returns the download filename of a client's config for
// a location: the client's at the main server, the client's and the
// location's names elsewhere, within the 15 characters of an interface name.
func ConfigFilenameAt(c *store.Client, li LocationInfo) string {
	if li.Main {
		return ConfigFilename(c)
	}
	loc := strings.TrimSuffix(ConfigFilename(&store.Client{Name: li.Name}), ".conf")
	if loc == "wg-client" {
		loc = "loc"
	}
	if len(loc) > 6 {
		loc = loc[:6]
	}
	name := strings.TrimSuffix(ConfigFilename(c), ".conf")
	if max := 15 - 1 - len(loc); len(name) > max {
		name = name[:max]
	}
	return name + "-" + loc + ".conf"
}

// NewLink is a one-time link that was just created.
type NewLink struct {
	Token   string // shown once
	Setup   bool   // the device makes its own key with it
	Expires time.Time
}

// NeedsSetup reports whether a link for c has to let the device make its
// key: it has none yet, or its private key is stored here and the settings
// want that no longer.
func (s *Settings) NeedsSetup(c *store.Client) bool {
	return c.KeyPending || s.DeviceKeysOnly && c.Managed()
}

// CreateOneTimeLink creates a single-use link for by: with setup, or when c
// needs one, a link through which the device makes its own key, otherwise
// one that hands out the configuration. It is recorded as
// client.link_created in the same step: a link that cannot be recorded is
// not created.
func (svc *Service) CreateOneTimeLink(ctx context.Context, c *store.Client, setup bool, by *store.User, ip string) (NewLink, error) {
	return svc.createOneTimeLink(ctx, c, setup, by, ip, "client.link_created", "")
}

// createOneTimeLink creates a link recorded as action, with details before
// its expiry.
func (svc *Service) createOneTimeLink(ctx context.Context, c *store.Client, setup bool, by *store.User, ip, action, details string) (NewLink, error) {
	s, err := svc.Settings(ctx)
	if err != nil {
		return NewLink{}, err
	}
	n := NewLink{Token: secure.RandomToken(32), Setup: setup || s.NeedsSetup(c),
		Expires: time.Now().Add(time.Duration(s.OneTimeLinkHours) * time.Hour)}
	kind := store.LinkConfig
	details += "expires " + n.Expires.UTC().Format(time.RFC3339)
	if n.Setup {
		kind = store.LinkSetup
		details += "; the device makes its own key"
	}
	e := auditEntry(by, ip, action, c.Name, details)
	err = svc.Store.CreateOneTimeLink(ctx, &store.OneTimeLink{
		TokenHash: secure.HashToken(n.Token), Kind: kind, CreatedBy: by.ID, ExpiresAt: n.Expires.Unix(),
	}, c, e)
	if err != nil {
		return NewLink{}, err
	}
	svc.logAudit(e)
	return n, nil
}

// ConsumeOneTimeLink uses up the link with tokenHash to c, recorded as
// otl.used with details in the same step: a link whose use cannot be
// recorded stays unused. It returns false when the link was used or has
// expired.
func (svc *Service) ConsumeOneTimeLink(ctx context.Context, tokenHash string, c *store.Client, ip, details string) (bool, error) {
	e := auditEntry(nil, ip, "otl.used", c.Name, details)
	used, err := svc.Store.ConsumeOneTimeLink(ctx, tokenHash, time.Now().Unix(), e)
	if err == nil && used {
		svc.logAudit(e)
	}
	return used, err
}
