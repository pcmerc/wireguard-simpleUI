package mail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// slowServer takes a second for each email, and fails while away.
type slowServer struct {
	Recorder
	away atomic.Bool
}

func (s *slowServer) Send(ctx context.Context, cfg Config, m Message) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second):
	}
	if s.away.Load() {
		return errors.New("421 try again later")
	}
	return s.Recorder.Send(ctx, cfg, m)
}

// What waits when the service is stopped is sent, or the log says that it was
// not: the pages and the audit log said that it is.
func TestMailAtStop(t *testing.T) {
	for _, tc := range []struct {
		name       string
		n          int
		away, back bool // the server, before the stop and after it
		sent, lost int
	}{
		{name: "few", n: 5, sent: 5},
		{name: "more than there is time for", n: 20, sent: 11, lost: 9}, // 3.5 and 8 seconds
		{name: "server away", n: 3, away: true, lost: 3},
		{name: "server back", n: 3, away: true, back: true, sent: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var log bytes.Buffer
				srv := &slowServer{}
				srv.away.Store(tc.away)
				m := NewMailer(func(context.Context) (Config, error) {
					return Config{Host: "smtp.example.com", From: "vpn@example.com"}, nil
				}, srv, slog.New(slog.NewTextHandler(&log, nil)))
				ctx, stop := context.WithCancel(t.Context())
				ended := make(chan struct{})
				go func() { m.Run(ctx); close(ended) }()
				for i := range tc.n {
					if !m.Enqueue(ctx, Message{To: fmt.Sprintf("%c@example.com", 'a'+i), Subject: "Invitation"}) {
						t.Fatal("not queued")
					}
				}
				time.Sleep(3500 * time.Millisecond) // the fourth is on its way
				srv.away.Store(tc.away && !tc.back)
				stop()
				at := time.Now()
				<-ended
				if d := time.Since(at); d > LastTries {
					t.Errorf("took %s", d)
				}
				got := map[string]int{}
				for _, msg := range srv.Messages() {
					got[msg.To]++
				}
				lost := strings.Count(log.String(), `msg="email not sent: the service stops"`)
				if len(got) != tc.sent || len(srv.Messages()) != tc.sent || lost != tc.lost {
					t.Errorf("sent %v, lost %d\n%s", got, lost, log.String())
				}
				// What comes later is not taken.
				if m.Enqueue(t.Context(), Message{To: "zoe@example.com"}) || !strings.Contains(log.String(), "z***@example.com") {
					t.Error("taken after the end")
				}
			})
		})
	}
}
