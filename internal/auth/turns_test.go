package auth

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// order lets the senders wait for the one place of a turns, one after the
// other, and returns in which order they got it, and who was refused.
func order(t *testing.T, senders ...string) (served, refused []string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		q := turns{free: 1}
		if err := q.take(context.Background()); err != nil {
			t.Fatal(err)
		}
		of := map[string]int{}
		for _, s := range senders {
			of[s]++
			name := fmt.Sprint(s, of[s])
			ctx := context.Background()
			if s != "server" {
				ctx = From(ctx, s, strings.HasPrefix(s, "user"))
			}
			go func() {
				if err := q.take(ctx); errors.Is(err, ErrBusy) {
					refused = append(refused, name)
					return
				} else if err != nil {
					t.Error(err)
				}
				served = append(served, name)
				q.give()
			}()
			synctest.Wait()
		}
		q.give()
		synctest.Wait()
		if q.free != 1 || len(q.waiting) != 0 {
			t.Errorf("in the end %d are free, %d wait", q.free, len(q.waiting))
		}
	})
	return served, refused
}

// Senders take turns, and the accounts that are signed in go first.
func TestTurns(t *testing.T) {
	got, _ := order(t, "a", "a", "a", "b", "user1", "user1", "c", "b", "user2", "server")
	if want := []string{"user11", "user21", "server1", "user12", "a1", "b1", "c1", "a2", "b2", "a3"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}

// A sender who goes on sending does not hold up those who come later, and
// they do not hold up what it sent before.
func TestTurnsGoOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := turns{free: 1}
		if err := q.take(context.Background()); err != nil {
			t.Fatal(err)
		}
		var served []string
		send := func(name string) {
			go func() {
				if err := q.take(From(context.Background(), name[:1], false)); err != nil {
					t.Error(err)
				}
				served = append(served, name)
			}()
			synctest.Wait()
		}
		for i := range 10 {
			send(fmt.Sprint("a", i))
		}
		for i := range 6 {
			q.give()
			synctest.Wait()
			send(fmt.Sprint(string(rune('p'+i)), 0)) // someone else each time
		}
		for range 10 {
			q.give()
			synctest.Wait()
		}
		if want := []string{"a0", "a1", "p0", "a2", "q0", "r0", "a3", "s0", "t0", "u0", "a4", "a5", "a6", "a7", "a8", "a9"}; !slices.Equal(served, want) {
			t.Errorf("order %v, want %v", served, want)
		}
	})
}

// With too many waiting, the last of whoever sent the most is refused: not
// who comes last.
func TestTurnsRefuse(t *testing.T) {
	many := slices.Repeat([]string{"a"}, maxWaiting)
	served, refused := order(t, append(slices.Clone(many), "a", "b", "user", "c")...)
	if want := []string{"a33", "a32", "a31"}; !slices.Equal(refused, want) {
		t.Errorf("refused %v, want %v", refused, want)
	}
	if want := []string{"user1", "a1", "b1", "c1", "a2"}; !slices.Equal(served[:5], want) || len(served) != maxWaiting+1 {
		t.Errorf("served %d: %v", len(served), served[:5])
	}
	// Of many senders, the newest is refused.
	var each []string
	for i := range maxWaiting + 2 {
		each = append(each, fmt.Sprint("n", i, "-"))
	}
	if served, refused = order(t, each...); len(served) != maxWaiting || !slices.Equal(refused, []string{"n32-1", "n33-1"}) {
		t.Errorf("served %d, refused %v", len(served), refused)
	}
	// Nor does one account that is signed in keep out the others.
	served, refused = order(t, append(slices.Repeat([]string{"user1"}, maxWaiting+5), "user2", "a")...)
	if !slices.Equal(served[:3], []string{"user11", "user21", "user12"}) || served[len(served)-1] != "a1" || len(refused) != 6 {
		t.Errorf("served %v, refused %v", served, refused)
	}
}

// While each of many networks has several waiting, whoever comes from another
// is let in: one of theirs is refused.
func TestTurnsNewcomer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := turns{free: 1}
		if err := q.take(context.Background()); err != nil {
			t.Fatal(err)
		}
		end, cancel := context.WithCancel(context.Background())
		const networks = maxWaiting - 4
		var waits [networks]atomic.Int32
		for round := range 3 * networks {
			for range 2 {
				for k := range waits {
					if waits[k].Load() < 2 {
						waits[k].Add(1)
						go func() {
							_ = q.take(From(end, fmt.Sprint("n", k), false))
							waits[k].Add(-1)
						}()
						synctest.Wait()
					}
				}
			}
			ctx, leave := context.WithCancel(From(context.Background(), "new", false))
			var err error
			go func() { err = q.take(ctx) }()
			synctest.Wait()
			if err != nil {
				t.Errorf("round %d: %v", round, err)
			}
			leave()
			synctest.Wait()
			q.give()
			synctest.Wait()
		}
		cancel()
		synctest.Wait()
	})
}

// Whoever no longer waits is not called, and leaves no place taken.
func TestTurnsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := turns{free: 1}
		_ = q.take(context.Background())
		short, cancel := context.WithTimeout(From(context.Background(), "a", false), time.Second)
		defer cancel()
		if err := q.take(short); !errors.Is(err, context.DeadlineExceeded) || len(q.waiting) != 0 {
			t.Fatalf("%v, %d wait", err, len(q.waiting))
		}
		q.give()
		if q.free != 1 {
			t.Fatal("no place is free")
		}
	})
	// Called at the moment it stops waiting: with one processor, before it
	// runs again after cancel.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for range 100 {
		q := turns{free: 1}
		_ = q.take(context.Background())
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error)
		go func() {
			err := q.take(ctx)
			if err == nil {
				q.give()
			}
			done <- err
		}()
		for waits := 0; waits == 0; runtime.Gosched() {
			q.mu.Lock()
			waits = len(q.waiting)
			q.mu.Unlock()
		}
		cancel()
		q.give()
		<-done
		if q.free != 1 || len(q.waiting) != 0 {
			t.Fatalf("%d free, %d wait", q.free, len(q.waiting))
		}
	}
}

// A password that nobody looked at is not a wrong one.
func TestPasswordNotChecked(t *testing.T) {
	h, err := HashPassword(context.Background(), "Correct-Horse-9")
	if err != nil {
		t.Fatal(err)
	}
	for range hashing {
		if err := hashes.take(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for name, encoded := range map[string]string{"an account": h, "one without a password": ""} {
		if ok, err := VerifyPassword(gone, encoded, "Correct-Horse-9"); ok || !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %t, %v", name, ok, err)
		}
	}
	if err := VerifyDummy(gone, "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("no account: %v", err)
	}
	if h, err := HashPassword(gone, "Correct-Horse-9"); h != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("a new one: %q, %v", h, err)
	}
	for range hashing {
		hashes.give()
	}
	if ok, err := VerifyPassword(gone, h, "Correct-Horse-9"); !ok || err != nil {
		t.Errorf("with a free place: %t, %v", ok, err)
	}
}
