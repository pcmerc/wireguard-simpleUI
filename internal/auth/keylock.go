package auth

import (
	"context"
	"sync"
)

// KeyLock holds one lock per key, such as an account name. The zero value is
// ready to use.
type KeyLock struct {
	mu   sync.Mutex
	held map[string]*keyLock
}

type keyLock struct {
	slot  chan struct{}
	users int // holding it or waiting for it
}

// Lock waits for the lock of key. It returns the function that releases it,
// which may be called again, or false when ctx ends first.
func (l *KeyLock) Lock(ctx context.Context, key string) (release func(), ok bool) {
	l.mu.Lock()
	if l.held == nil {
		l.held = map[string]*keyLock{}
	}
	k := l.held[key]
	if k == nil {
		k = &keyLock{slot: make(chan struct{}, 1)}
		l.held[key] = k
	}
	k.users++
	l.mu.Unlock()
	leave := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if k.users--; k.users == 0 {
			delete(l.held, key)
		}
	}
	select {
	case k.slot <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, false
	}
	return sync.OnceFunc(func() {
		<-k.slot
		leave()
	}), true
}
