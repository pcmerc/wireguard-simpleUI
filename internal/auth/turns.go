package auth

import (
	"context"
	"errors"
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
}

type turn struct {
	sender
	called chan error // what became of it, once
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
	w := &turn{from, make(chan error, 1)}
	t.waiting = append(t.waiting, w)
	if n, last := t.places(w.signedIn, true); n > maxWaiting {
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

// give returns the place of take.
func (t *turns) give() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.next()
}

// next gives a place that is no longer used to who waits for one.
func (t *turns) next() {
	for _, signedIn := range []bool{true, false} {
		if _, w := t.places(signedIn, false); w != nil {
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

// places returns how many wait of those who are signed in, or are not, and
// which of them is the first or the last: the first request of every sender
// comes before the second of any, and in that order the oldest.
func (t *turns) places(signedIn, last bool) (n int, found *turn) {
	of, at := map[string]int{}, 0
	for _, w := range t.waiting {
		if w.signedIn != signedIn {
			continue
		}
		n++
		place := of[w.key]
		of[w.key]++
		if found == nil || last && place >= at || !last && place < at {
			found, at = w, place
		}
	}
	return n, found
}
