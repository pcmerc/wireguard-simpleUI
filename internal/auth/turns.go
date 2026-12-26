package auth

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
)

// ErrBusy is the error for a password that was not looked at, because too
// many others wait for that already. It says nothing about the password.
var ErrBusy = errors.New("auth: too many passwords wait to be checked")

const (
	// hashing is how many passwords are hashed at the same time: each takes
	// 64 MiB.
	hashing = 4
	// maxWaiting bounds how many sign-ins wait for that, and how many
	// requests of accounts that are signed in: each holds its request in
	// memory, and more would wait for longer than their sender does.
	maxWaiting = 32
)

type senderKey struct{}

type sender struct {
	key      string
	signedIn bool
}

// From returns a context for the request of key, who is signed in or not:
// the ID of an account, or the network that a sign-in comes from. Passwords
// of accounts that are signed in are hashed first, and in both groups those
// of one sender take turns with those of the others, so that nobody keeps
// everyone else waiting. Without it, a context is one of the server's own,
// which goes first.
func From(ctx context.Context, key string, signedIn bool) context.Context {
	return context.WithValue(ctx, senderKey{}, sender{key, signedIn})
}

// turns lets few passwords be hashed at the same time and decides which is
// next.
type turns struct {
	mu      sync.Mutex
	free    int
	waiting []*turn // oldest first; none while a place is free
	// round is the one of whoever was let in last, of those who are signed
	// in (1) and those who are not (0). Who comes later is in the next one,
	// so that nobody waits for more than one round of the others.
	round [2]uint64
}

type turn struct {
	sender
	round  uint64     // each sender has one turn in every round
	called chan error // what became of it, once
}

// group is the index of the sender's group in turns.round.
func (s sender) group() int {
	if s.signedIn {
		return 1
	}
	return 0
}

// take waits for a place, which give must return. It fails with ErrBusy when
// too many wait, and when ctx ends.
func (t *turns) take(ctx context.Context) error {
	from, ok := ctx.Value(senderKey{}).(sender)
	if !ok {
		from.signedIn = true
	}
	t.mu.Lock()
	if t.free > 0 {
		t.free--
		t.mu.Unlock()
		return nil
	}
	w := &turn{sender: from, round: t.round[from.group()] + 1, called: make(chan error, 1)}
	for _, o := range t.waiting {
		if o.sender == from {
			w.round = o.round + 1 // the last one of theirs counts
		}
	}
	t.waiting = append(t.waiting, w)
	if n, last := t.most(from.group()); n > maxWaiting {
		t.call(last, ErrBusy)
	}
	t.mu.Unlock()
	select {
	case err := <-w.called:
		return err
	case <-ctx.Done():
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if slices.Contains(t.waiting, w) {
		t.call(w, ctx.Err())
	} else if <-w.called == nil {
		t.next()
	}
	return ctx.Err()
}

// give returns the place of take. The memory that it was for is freed first:
// it is garbage, which otherwise stays until there is as much of it again, and
// the next password would take its own on top.
func (t *turns) give() {
	runtime.GC()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.next()
}

// next gives a place that is no longer used to who waits for one.
func (t *turns) next() {
	for _, group := range []int{1, 0} {
		if w := t.first(group); w != nil {
			t.round[group] = w.round
			t.call(w, nil)
			return
		}
	}
	t.free++
}

// call ends the waiting of w.
func (t *turns) call(w *turn, err error) {
	i := slices.Index(t.waiting, w)
	t.waiting = slices.Delete(t.waiting, i, i+1)
	w.called <- err
}

// first returns whose turn it is of group: earlier rounds come first, and in a
// round those who came first.
func (t *turns) first(group int) (found *turn) {
	for _, w := range t.waiting {
		if w.group() == group && (found == nil || w.round < found.round) {
			found = w
		}
	}
	return found
}

// most returns how many of group wait, and the last one of the sender that has
// the most of them; of several such senders, the newest.
func (t *turns) most(group int) (n int, found *turn) {
	of, at := map[sender]int{}, 0
	for _, w := range t.waiting {
		if w.group() != group {
			continue
		}
		n++
		if of[w.sender]++; of[w.sender] >= at {
			found, at = w, of[w.sender]
		}
	}
	return n, found
}
