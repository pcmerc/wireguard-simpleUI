package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func rounds() int {
	if os.Getenv("WGSUI_TEST_DB_DRIVER") == "" {
		return 10
	}
	return 40
}

// at runs the functions at the same time and returns their errors.
func at(fns ...func() error) []error {
	errs := make([]error, len(fns))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, fn := range fns {
		wg.Go(func() {
			<-start
			errs[i] = fn()
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// Email addresses are unique across accounts, also when accounts are
// created or changed at the same time: the check and the write run alone.
func TestEmailUniqueAcrossAccounts(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	alice := &User{Username: "alice", Email: "alice@example.test", Role: "user", ClientQuota: -1}
	if err := s.CreateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, &User{Username: "alice2", Email: "alice@example.test", Role: "user"}); !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("second account with the address: %v", err)
	}
	// Accounts without an address do not collide.
	for _, n := range []string{"x1", "x2"} {
		if err := s.CreateUser(ctx, &User{Username: n, Role: "user"}); err != nil {
			t.Fatal(err)
		}
	}
	bob := &User{Username: "bob", Email: "bob@example.test", Role: "user", ClientQuota: -1}
	if err := s.CreateUser(ctx, bob); err != nil {
		t.Fatal(err)
	}
	bob.Email = "alice@example.test"
	if err := s.UpdateUser(ctx, bob); !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("update to another account's address: %v", err)
	}
	if got, _ := s.GetUser(ctx, bob.ID); got.Email != "bob@example.test" {
		t.Fatalf("bob's address is %q", got.Email)
	}
	// An account keeps its own address on other changes.
	bob.Email, bob.DisplayName = "bob@example.test", "Bob"
	if err := s.UpdateUser(ctx, bob); err != nil {
		t.Fatal(err)
	}

	for i := range rounds() {
		email := fmt.Sprintf("race%d@example.test", i)
		var fns []func() error
		for j := range 4 {
			fns = append(fns, func() error {
				return s.CreateUser(ctx, &User{Username: fmt.Sprintf("r%d-%d", i, j), Email: email, Role: "user"})
			})
		}
		// An existing account changing to the address at the same time.
		other := &User{Username: fmt.Sprintf("o%d", i), Role: "user"}
		if err := s.CreateUser(ctx, other); err != nil {
			t.Fatal(err)
		}
		fns = append(fns, func() error {
			o := *other
			o.Email = email
			return s.UpdateUser(ctx, &o)
		})
		ok := 0
		for _, err := range at(fns...) {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, ErrEmailInUse):
				t.Fatalf("round %d: %v", i, err)
			}
		}
		users, err := s.FindUsersByEmail(ctx, email)
		if err != nil {
			t.Fatal(err)
		}
		if ok != 1 || len(users) != 1 {
			t.Fatalf("round %d: %d writes succeeded, %d accounts have the address", i, ok, len(users))
		}
	}
}

// An account takes at most one identity from each provider, so an address
// the provider gives to someone else cannot link a second identity to it.
func TestOneIdentityPerProvider(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := &User{Username: "jo", Email: "jo@example.test", Role: "user"}
	if _, err := s.CreateSSOUser(ctx, u, &SSOIdentity{Provider: "corp", Subject: "employee-1", Email: u.Email}, nil); err != nil {
		t.Fatal(err)
	}
	if l, err := s.GetSSOIdentity(ctx, "corp", "employee-1"); err != nil || l.UserID != u.ID {
		t.Fatalf("created account not linked: %v %v", l, err)
	}
	if err := s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "corp", Subject: "employee-2", UserID: u.ID, Email: u.Email}); !errors.Is(err, ErrProviderLinked) {
		t.Fatalf("second identity of the provider: %v", err)
	}
	if err := s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "github", Subject: "42", UserID: u.ID, Email: u.Email}); err != nil {
		t.Fatalf("identity of another provider: %v", err)
	}
	// A creation whose address is taken links nothing.
	if _, err := s.CreateSSOUser(ctx, &User{Username: "jo2", Email: u.Email, Role: "user"}, &SSOIdentity{Provider: "corp", Subject: "employee-3", Email: u.Email}, nil); !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("creation with a taken address: %v", err)
	}
	if _, err := s.GetSSOIdentity(ctx, "corp", "employee-3"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("identity of the refused creation: %v", err)
	}

	for i := range rounds() {
		v := &User{Username: fmt.Sprintf("v%d", i), Email: fmt.Sprintf("v%d@example.test", i), Role: "user"}
		if err := s.CreateUser(ctx, v); err != nil {
			t.Fatal(err)
		}
		var fns []func() error
		for j := range 4 {
			fns = append(fns, func() error {
				return s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "corp", Subject: fmt.Sprintf("v%d-%d", i, j), UserID: v.ID, Email: v.Email})
			})
		}
		ok := 0
		for _, err := range at(fns...) {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, ErrProviderLinked):
				t.Fatalf("round %d: %v", i, err)
			}
		}
		links, err := s.ListSSOIdentities(ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		if ok != 1 || len(links) != 1 {
			t.Fatalf("round %d: %d links succeeded, account has %d", i, ok, len(links))
		}
	}
}
