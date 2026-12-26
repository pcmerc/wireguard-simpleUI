package mail

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Resolver returns the current SMTP configuration. It is called for every
// delivery attempt so settings changes apply without a restart.
type Resolver func(ctx context.Context) (Config, error)

// Mailer queues messages and delivers them in the background, so request
// handlers never block on (or reveal timing of) SMTP.
type Mailer struct {
	resolve Resolver
	sender  Sender
	log     *slog.Logger
	queue   chan Message
	retries []time.Duration
	last    time.Duration // how long Run still sends once it is stopped

	mu    sync.Mutex
	ended bool // nobody takes from queue any more
}

// LastTries is how long what still waits is sent after the end of Run's
// context. The rest of the program stops in the same time.
const LastTries = 8 * time.Second

// NewMailer returns a mailer with a bounded queue.
func NewMailer(resolve Resolver, sender Sender, log *slog.Logger) *Mailer {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Mailer{
		resolve: resolve, sender: sender, log: log,
		queue:   make(chan Message, 256),
		retries: []time.Duration{10 * time.Second, time.Minute, 5 * time.Minute},
		last:    LastTries,
	}
}

// Configured reports whether email can be sent.
func (m *Mailer) Configured(ctx context.Context) bool {
	cfg, err := m.resolve(ctx)
	return err == nil && cfg.Enabled()
}

// Enqueue schedules msg for delivery. It never blocks; it returns false when
// email is not configured or the queue is full.
func (m *Mailer) Enqueue(ctx context.Context, msg Message) bool {
	if !m.Configured(ctx) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ended {
		m.notSent(msg)
		return false
	}
	select {
	case m.queue <- msg:
		return true
	default:
		m.log.Warn("mail queue full; message dropped", "to", redact(msg.To))
		return false
	}
}

// SendNow delivers msg synchronously (used for the test email).
func (m *Mailer) SendNow(ctx context.Context, msg Message) error {
	cfg, err := m.resolve(ctx)
	if err != nil {
		return err
	}
	if !cfg.Enabled() {
		return ErrNotConfigured
	}
	return m.sender.Send(ctx, cfg, msg)
}

// Run delivers queued messages until ctx is cancelled. Then it tries once more
// what still waits, for LastTries in all, and logs what is not sent.
func (m *Mailer) Run(ctx context.Context) {
	// What is just being sent is not cut off: the mail server may have it
	// already, and would get it twice.
	sending, cut := context.WithCancel(context.WithoutCancel(ctx))
	defer cut()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(m.last, cut) })()

	var retries sync.WaitGroup
	var mu sync.Mutex
	var again []Message // failed before
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case msg := <-m.queue:
			if m.deliver(sending, msg) == nil {
				continue
			}
			// Retry in the background without blocking the queue.
			retries.Go(func() {
				if !m.retry(ctx, sending, msg) {
					mu.Lock()
					defer mu.Unlock()
					again = append(again, msg)
				}
			})
		}
	}
	retries.Wait()
	m.mu.Lock()
	m.ended = true
	m.mu.Unlock()
	close(m.queue) // Enqueue sends no more
	for msg := range m.queue {
		m.lastTry(sending, msg)
	}
	for _, msg := range again {
		m.lastTry(sending, msg)
	}
}

// retry tries msg again, later and later. It returns false when ctx ended
// before it was sent or given up.
func (m *Mailer) retry(ctx, sending context.Context, msg Message) bool {
	for _, d := range m.retries {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
		}
		if m.deliver(sending, msg) == nil {
			return true
		}
	}
	m.log.Error("giving up delivering email", "to", redact(msg.To), "subject", msg.Subject)
	return true
}

func (m *Mailer) lastTry(ctx context.Context, msg Message) {
	if ctx.Err() != nil || m.deliver(ctx, msg) != nil {
		m.notSent(msg)
	}
}

// notSent logs that msg is lost.
func (m *Mailer) notSent(msg Message) {
	m.log.Error("email not sent: the service stops", "to", redact(msg.To), "subject", msg.Subject)
}

func (m *Mailer) deliver(ctx context.Context, msg Message) error {
	cfg, err := m.resolve(ctx)
	if err == nil && !cfg.Enabled() {
		err = ErrNotConfigured
	}
	if err == nil {
		err = m.sender.Send(ctx, cfg, msg)
	}
	if err != nil {
		// The mail server's answer often repeats the address.
		m.log.Warn("sending email failed", "to", redact(msg.To), "err", HideAddresses(strings.ReplaceAll(err.Error(), msg.To, redact(msg.To))))
		return err
	}
	m.log.Info("email sent", "to", redact(msg.To), "subject", msg.Subject)
	return nil
}

// redact hides most of the local part of an address in logs.
func redact(addr string) string {
	local, domain, ok := cutLast(addr, "@")
	if !ok || local == "" {
		return "***"
	}
	_, n := utf8.DecodeRuneInString(local)
	return local[:n] + "***@" + domain
}

func cutLast(s, sep string) (string, string, bool) {
	for i := len(s) - len(sep); i >= 0; i-- {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}
	return s, "", false
}

// Recorder is a Sender that records messages instead of sending them. It is
// intended for tests and the mock development mode.
type Recorder struct {
	mu   sync.Mutex
	msgs []Message
	Err  error
}

// Send records m.
func (r *Recorder) Send(_ context.Context, _ Config, m Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Err != nil {
		return r.Err
	}
	r.msgs = append(r.msgs, m)
	return nil
}

// Messages returns a copy of the recorded messages.
func (r *Recorder) Messages() []Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Message(nil), r.msgs...)
}
