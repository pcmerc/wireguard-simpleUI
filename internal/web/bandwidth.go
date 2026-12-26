package web

import (
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// bandwidthForm is a store.Bandwidth as a form shows it; the names of its
// fields begin with Prefix.
type bandwidthForm struct {
	P      *Page
	Prefix string
	store.Bandwidth
}

func (f bandwidthForm) Name(field string) string { return f.Prefix + "_" + field }

// Periods and Actions are the choices, the first of which is suggested.
func (f bandwidthForm) Periods() []string {
	return []string{store.PeriodMonth, store.PeriodWeek, store.PeriodDay}
}
func (f bandwidthForm) Actions() []string { return store.Actions }

// GiB and Mbit are what the inputs show: nothing where there is no limit, and
// what was entered where it could not be read.
func (f bandwidthForm) GiB(field string, v int64) string {
	if v <= 0 {
		return f.entered(field, v < 0)
	}
	return store.GiB(v)
}

func (f bandwidthForm) Mbit(field string, v int) string {
	if v <= 0 {
		return f.entered(field, v < 0)
	}
	return store.Mbit(v)
}

func (f bandwidthForm) entered(field string, refused bool) string {
	if !refused {
		return ""
	}
	return f.P.r.PostFormValue(f.Name(field))
}

// parseBandwidth reads the fields of a bandwidthForm. What cannot be read is
// refused when it is saved.
func parseBandwidth(r *http.Request, prefix string) store.Bandwidth {
	number := func(field string, unit, most float64) int64 {
		v := strings.TrimSpace(r.PostFormValue(prefix + "_" + field))
		if v == "" {
			return 0
		}
		n, err := strconv.ParseFloat(v, 64)
		if n = math.Round(n * unit); err != nil || !(n >= 0 && n <= most) || n == 0 && strings.Trim(v, "0.") != "" {
			return -1
		}
		return int64(n)
	}
	speed := func(field string) int { return int(number(field, 1000, store.MaxSpeed)) }
	b := store.Bandwidth{Bytes: number("data", 1<<30, store.MaxBytes), Up: speed("up"), Down: speed("down")}
	if b.Bytes != 0 {
		b.Period, b.Action = r.PostFormValue(prefix+"_period"), r.PostFormValue(prefix+"_action")
		if b.Action == store.ActionSlow {
			b.Slow = speed("slow")
		}
	}
	return b
}

// parseOwnBandwidth reads the limits of one client or user.
func parseOwnBandwidth(r *http.Request) store.OwnBandwidth {
	if r.PostFormValue("bandwidth_own") != "on" {
		return store.OwnBandwidth{}
	}
	return store.OwnBandwidth{Set: true, Bandwidth: parseBandwidth(r, "bandwidth")}
}

// bandwidthRow is a limit and how much of it is used, as pages show it.
type bandwidthRow struct {
	store.BandwidthUse
	P     *Page
	Title string
	Reset string // where the count can be made to begin anew; "": it cannot
	// Before says that some of it was moved before the client was given to
	// the viewer, who is not shown how much.
	Before bool
	// By are the clients that moved the most, of what a user moved.
	By     []store.ClientUse
	Linked bool // whether the viewer sees all of them
}

// Shown reports whether there is any limit.
func (b bandwidthRow) Shown() bool { return b.Bandwidth != store.Bandwidth{} }

// UpNow and DownNow are the speeds that hold now, "" for any.
func (b bandwidthRow) UpNow() string {
	up, _ := b.Speeds()
	return speedText(up)
}

func (b bandwidthRow) DownNow() string {
	_, down := b.Speeds()
	return speedText(down)
}

// SpeedText writes kbit/s for people.
func (bandwidthRow) SpeedText(kbit int) string { return speedText(kbit) }

func speedText(kbit int) string {
	if kbit == 0 {
		return ""
	}
	return core.FormatSpeed(kbit)
}

// clientBandwidth returns the limits of the client c that the viewer may
// see: what all clients of an owner moved together is only for the owner
// and those who manage the accounts.
func (s *Server) clientBandwidth(r *http.Request, p *Page, a *store.Access, c clientRow) []bandwidthRow {
	if a == nil {
		return nil
	}
	rc := getRC(r)
	own := bandwidthRow{BandwidthUse: a.ClientBandwidth(c.Client), P: p, Title: s.tr(r, "bandwidth.this_client")}
	if rc.subject.Can(rbac.ResourcesManage) {
		own.Reset = "/clients/" + c.ID + "/bandwidth"
	}
	own.Before = rc.subject.Scope().OnlyAsOwner(c.Client) && own.BandwidthUse.Before(c.Client)
	rows := []bandwidthRow{own}
	if manages := rc.subject.Can(rbac.UsersManage); c.OwnerID != "" && (manages || c.OwnerID == rc.user.ID) {
		all := s.userBandwidth(r, p, a, c.OwnerID, c.OwnerName)
		if !manages {
			all.Reset = ""
		}
		rows = append(rows, all)
	}
	return slices.DeleteFunc(rows, func(b bandwidthRow) bool { return !b.Shown() })
}

// userBandwidth returns the limits of the user id with all their clients.
func (s *Server) userBandwidth(r *http.Request, p *Page, a *store.Access, id, name string) bandwidthRow {
	rc := getRC(r)
	b := bandwidthRow{BandwidthUse: a.UserBandwidth(id), P: p,
		Title: s.tr(r, "bandwidth.all_clients", name), Reset: "/users/" + id + "/action", Linked: rc.subject.Scope().All}
	if b.Bytes > 0 && b.Moved > 0 {
		var err error
		if b.By, err = s.svc.Store.UsedBy(r.Context(), id, b.BandwidthUse, !b.Linked, 5); err != nil {
			s.log.Warn("reading what the clients of a user moved failed", "err", err)
		}
	}
	return b
}

// dataUntil returns until when the client c is cut off or slowed down
// because its data or its owner's is used up; 0: it is not.
func dataUntil(a *store.Access, c *store.Client) (cut, slowed int64) {
	for _, u := range []store.BandwidthUse{a.ClientBandwidth(c), a.UserBandwidth(c.OwnerID)} {
		if u.Cut() {
			cut = max(cut, u.Ends)
		}
		if u.Slowed() {
			slowed = max(slowed, u.Ends)
		}
	}
	return cut, slowed
}

// movedText is what was counted before a reset, for the audit log.
func movedText(m store.Moved) string {
	return fmt.Sprintf("counted until %s: %d bytes on this day, %d in this week, %d in this month", time.Now().UTC().Format(time.RFC3339), m.Day, m.Week, m.Month)
}

func (s *Server) handleClientBandwidthReset(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsState)
	if !ok {
		return
	}
	was, err := s.svc.ResetBandwidth(r.Context(), store.ClientSubject(c.ID))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "client.data_reset", c.Name, movedText(was))
	redirect(w, r, "/clients/"+c.ID+"?flash=flash.data_reset")
}
