package auditfwd

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// unsteady is a log server that fails in the ways of its list, one for each
// connection, and then works.
type unsteady struct {
	t    *testing.T
	fail []string
	end  string // what the last one does when the forwarding stops

	mu      sync.Mutex
	have    map[string]bool
	counted int
	rnd     *rand.Rand
}

// read takes complete messages from c until limit bytes were read, or it ends.
func (u *unsteady) read(c net.Conn, limit int, pause time.Duration) {
	r := bufio.NewReaderSize(c, 512)
	for n := 0; n < limit; {
		size, err := r.ReadString(' ')
		if err != nil {
			return
		}
		k, err := strconv.Atoi(strings.TrimSpace(size))
		if err != nil {
			u.t.Errorf("frame %q", size)
			return
		}
		b := make([]byte, k)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		n += len(size) + k
		e := parse(u.t, string(b))
		u.mu.Lock()
		if e.Action == "audit.forward_dropped" {
			var d int
			_, _ = fmt.Sscan(e.Details, &d)
			u.counted += d
		} else {
			u.have[e.ID] = true
		}
		u.mu.Unlock()
		time.Sleep(pause)
	}
}

func (u *unsteady) serve(l net.Listener) {
	for i := 0; ; i++ {
		c, err := l.Accept()
		if err != nil {
			return
		}
		how := "works"
		if i < len(u.fail) {
			how = u.fail[i]
		}
		some := u.rnd.IntN(300_000)
		reset := func() { _ = c.(*net.TCPConn).SetLinger(0); c.Close() }
		switch how {
		case "at once":
			c.Close()
		case "closes":
			u.read(c, some, 0)
			c.Close() // with what is unread, that is a reset
		case "resets":
			u.read(c, some, 0)
			reset()
		case "stops reading":
			u.read(c, some, 0)
			time.Sleep(time.Duration(u.rnd.IntN(1500)) * time.Millisecond)
			reset()
		case "slow":
			u.read(c, some/4, 2*time.Millisecond)
			reset()
		case "never answers":
			go func() { time.Sleep(30 * time.Second); reset() }()
		default:
			go func() { u.read(c, 1<<40, 0); c.Close() }()
		}
	}
}

var leftRe = regexp.MustCompile(`before the stop.* entries=(\d+)`)

// Whatever a log server does while it gets entries: each arrives in the end, or
// is counted, in what the log server gets or in the log of a stop.
func TestUnsteadyLogServer(t *testing.T) {
	ways := []string{"at once", "closes", "resets", "stops reading", "slow"}
	for i := range 8 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			seed := rand.Uint64()
			rnd := rand.New(rand.NewPCG(seed, 1))
			u := &unsteady{t: t, have: map[string]bool{}, rnd: rand.New(rand.NewPCG(seed, 2))}
			for range 1 + rnd.IntN(3) {
				u.fail = append(u.fail, ways[rnd.IntN(len(ways))])
			}
			down := i%4 == 3 // gone when the forwarding stops
			l := listen(t)
			go u.serve(l)
			var log records
			f := quick(t, "tcp://"+l.Addr().String(), "", slog.New(slog.NewTextHandler(&log, nil)), time.Minute)
			sent := 0
			for range 6 {
				for range rnd.IntN(1200) {
					sent++
					e := entry(sent)
					e.Details = strings.Repeat("d", rnd.IntN(600))
					f.Send(e)
				}
				time.Sleep(time.Duration(rnd.IntN(700)) * time.Millisecond)
			}
			if down {
				l.Close()
			} else {
				for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
					u.mu.Lock()
					n := len(u.have) + u.counted
					u.mu.Unlock()
					if n >= sent {
						break
					}
				}
			}
			closeNow(t, f)
			time.Sleep(200 * time.Millisecond)
			u.mu.Lock()
			defer u.mu.Unlock()
			left := 0
			if m := leftRe.FindStringSubmatch(log.String()); m != nil {
				left, _ = strconv.Atoi(m[1])
			}
			missing := sent - len(u.have)
			t.Logf("%v, down %t: %d sent, %d missing, %d counted, %d left at the stop", u.fail, down, sent, missing, u.counted, left)
			if missing > u.counted+left {
				t.Errorf("seed %d: %d entries are missing, %d counted and %d left\n%s", seed, missing, u.counted, left, log.String())
			}
			if !down && left > 0 {
				t.Errorf("seed %d: %d left though the log server works", seed, left)
			}
		})
	}
}
