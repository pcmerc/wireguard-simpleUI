package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

func auditIDs(list []*AuditEntry) []string {
	var out []string
	for _, e := range list {
		out = append(out, e.ID)
	}
	return out
}

// A search finds names in any script, whatever their case.
func TestSearchOfNames(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	for i, n := range []string{"Österreich", "ÉMILE", "Дмитрий", "plain"} {
		if err := s.AddAudit(ctx, &AuditEntry{Actor: "ann", Action: "client.created", Target: n}); err != nil {
			t.Fatal(err)
		}
		c := &Client{Name: n, PublicKey: fmt.Sprint("key", i)}
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveHistory(ctx, &HistoryBatch{Mark: int64(i + 1), New: []*Connection{{ClientID: c.ID, LocationID: MainLocation, Address: "192.0.2.1", Network: "192.0.2.0/24", StartedAt: 1, LastSeen: 2}}}); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{n, strings.ToLower(n), strings.ToUpper(n)} {
			if list, _, err := s.ListAudit(ctx, AuditFilter{Query: q}, 10, 0); err != nil || len(list) != 1 || list[0].Target != n {
				t.Errorf("audit log: %q finds %d (%v)", q, len(list), err)
			}
			if list, _, err := s.ListConnections(ctx, HistoryFilter{Query: q, Scope: ClientScope{All: true}}, 10, 0); err != nil || len(list) != 1 || list[0].ClientID != c.ID {
				t.Errorf("activity: %q finds %d (%v)", q, len(list), err)
			}
		}
	}
}

func TestAuditFilter(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i, e := range []AuditEntry{
		{Actor: "Bob", Action: "client.created", Target: "laptop"},
		{Actor: "ann", Action: "clients.imported", Target: "10_%"},
		{Actor: "system", Action: "clientele.x", Target: "bob"},
		{Actor: "ann", Action: "login.success", Target: "ann"},
	} {
		e.ID, e.At = fmt.Sprint(i+1), int64(i+1)*10
		if err := s.AddAudit(ctx, &e); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		f    AuditFilter
		want string
	}{
		{"all", AuditFilter{}, "4 3 2 1"},
		{"query, whatever its case", AuditFilter{Query: " BOB "}, "3 1"},
		{"query with wildcards", AuditFilter{Query: "_%"}, "2"},
		{"actions", AuditFilter{Actions: []string{"client.", "clients."}}, "2 1"},
		{"query and actions", AuditFilter{Query: "ann", Actions: []string{"login."}}, "4"},
		{"query or actions never", AuditFilter{Query: "bob", Actions: []string{"login."}}, ""},
		{"from", AuditFilter{From: 20}, "4 3 2"},
		{"to", AuditFilter{To: 20}, "1"},
		{"both", AuditFilter{From: 20, To: 40, Query: "b"}, "3"},
	} {
		list, total, err := s.ListAudit(ctx, c.f, 10, 0)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := strings.Join(auditIDs(list), " "); got != c.want || total != len(list) {
			t.Errorf("%s: %q (total %d), want %q", c.name, got, total, c.want)
		}
		var each []string
		if err := s.EachAudit(ctx, c.f, 1, func(p []*AuditEntry) error { each = append(each, auditIDs(p)...); return nil }); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := strings.Join(each, " "); got != c.want {
			t.Errorf("%s: read one by one %q, want %q", c.name, got, c.want)
		}
	}
}

// EachAudit reads every entry once, also where many have the same time and
// others are added and removed meanwhile.
func TestEachAudit(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	const n = 25
	for i := range n {
		if err := s.AddAudit(ctx, &AuditEntry{ID: fmt.Sprintf("%02d", i), At: int64(i/7 + 1), Action: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, size := range []int{1, 4, 7, n, n + 1} {
		var got []string
		pages := 0
		err := s.EachAudit(ctx, AuditFilter{To: 100}, size, func(p []*AuditEntry) error {
			pages++
			if len(p) > size {
				t.Errorf("a page of %d, want at most %d", len(p), size)
			}
			got = append(got, auditIDs(p)...)
			return s.AddAudit(ctx, &AuditEntry{Action: "meanwhile", At: 1000})
		})
		if err != nil {
			t.Fatal(err)
		}
		sorted := slices.Clone(got)
		slices.Sort(sorted)
		if len(got) != n || len(slices.Compact(sorted)) != n {
			t.Errorf("size %d: %d entries in %d pages, %d of them different", size, len(got), pages, len(slices.Compact(sorted)))
		}
		if !slices.IsSortedFunc(got, func(a, b string) int { return strings.Compare(b, a) }) {
			t.Errorf("size %d: not newest first: %v", size, got)
		}
	}
	stop := errors.New("stop")
	if err := s.EachAudit(ctx, AuditFilter{}, 5, func([]*AuditEntry) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("the function's error is lost: %v", err)
	}
}

// Old entries are deleted in parts of 500, also when more than that are of the
// same moment.
func TestPurgeAuditInParts(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	n := 0
	add := func(count int, at func(i int) int) {
		var rows []string
		for i := range count {
			n++
			rows = append(rows, fmt.Sprintf("('%05d', %d, '', '', 'x', '', '', '')", n, at(i)))
		}
		storetest.Exec(t, s, "INSERT INTO audit_log (id, at, actor_id, actor, action, target, details, ip) VALUES "+strings.Join(rows, ","))
	}
	add(520, func(i int) int { return i + 1 })
	add(1020, func(int) int { return 5000 })
	add(480, func(i int) int { return 6000 + i })
	add(3, func(i int) int { return 10000 + i })
	for _, tc := range []struct {
		before int64
		left   int
	}{{1, 2023}, {5000, 1503}, {10000, 3}, {10000, 3}, {10002, 1}} {
		if err := s.PurgeAudit(ctx, tc.before); err != nil {
			t.Fatal(err)
		}
		if _, total, err := s.ListAudit(ctx, AuditFilter{}, 10, 0); err != nil || total != tc.left {
			t.Errorf("before %d: %d left, want %d: %v", tc.before, total, tc.left, err)
		}
	}
}
