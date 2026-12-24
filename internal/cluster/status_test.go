package cluster

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
)

const statusKey = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="

func TestReadStatus(t *testing.T) {
	b, err := json.Marshal(peerStat{PublicKey: statusKey, Rx: 3, Tx: 7})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		body  string
		peers int
	}{
		"empty":             {`{}`, 0},
		"no peers":          {`{"version":"1.2.3","peers":[]}`, 0},
		"null":              {`{"version":"1.2.3","peers":null,"time":5}`, 0},
		"as it is sent":     {`{"version":"1.2.3","peers":[` + string(b) + `],"time":5}`, 1},
		"unknown fields":    {`{"new":{"a":[1,{"b":null}],"c":"x"},"more":[],"last":1,"version":"1.2.3","peers":[` + string(b) + `]}`, 1},
		"without a key":     {`{"peers":[{},{"rx":5},` + string(b) + `]}`, 1},
		"below zero":        {`{"peers":[` + strings.Replace(string(b), ":3", ":-3", 1) + `]}`, 0},
		"more than allowed": {`{"peers":[` + strings.Repeat(string(b)+",", 9) + string(b) + `],"version":"1.2.3","time":5}`, 4},
		"several lists":     {`{"peers":[` + string(b) + `,` + string(b) + `],"peers":[` + string(b) + `,` + string(b) + `,` + string(b) + `]}`, 4},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := readStatus(strings.NewReader(tc.body), 4)
			if err != nil {
				t.Fatal(err)
			}
			if len(req.Peers) != tc.peers {
				t.Errorf("%d peers, want %d", len(req.Peers), tc.peers)
			}
			if strings.Contains(tc.body, `"version"`) && req.Version != "1.2.3" || strings.Contains(tc.body, `"time"`) && req.Time != 5 {
				t.Errorf("read %+v", req)
			}
		})
	}
	for _, body := range []string{``, `[]`, `null`, `5`, `{`, `{"peers":5}`, `{"peers":{}}`, `{"peers":[5]}`, `{"peers":[` + string(b),
		`{"peers":[` + string(b) + `]`, `{"peers":[` + strings.Repeat(string(b)+",", 9), `{"version":5}`, `{"new":[`, `{"new"}`, `{"peers":[{"rx":`} {
		if req, err := readStatus(strings.NewReader(body), 4); err == nil {
			t.Errorf("%q is taken: %+v", body, req)
		}
	}
	long := strings.Repeat("x", 2*maxStatusValue)
	for _, body := range []string{`{"version":"` + long + `"}`, `{"new":"` + long + `"}`, `{"` + long + `":1}`, `{"peers":[{"endpoint":"` + long + `"}]}`} {
		if _, err := readStatus(strings.NewReader(body), 4); !errors.Is(err, errStatusValue) {
			t.Errorf("a value of %d bytes: %v", len(long), err)
		}
	}
	// Many small ones are no large one.
	if req, err := readStatus(strings.NewReader(`{"new":[`+strings.Repeat("1,", 2*maxStatusValue)+`1],"version":"1.2.3"}`), 4); err != nil || req.Version != "1.2.3" {
		t.Errorf("%+v %v", req, err)
	}
}

// What a worker sends is not kept in memory when it says nothing.
func TestReadStatusMemory(t *testing.T) {
	body := []byte(`{"peers":[` + strings.Repeat("{},", (maxStatusBody-20)/3) + `{}]}`)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	r := &peakReader{r: bytes.NewReader(body)}
	req, err := readStatus(r, core.MaxReportPeers)
	runtime.ReadMemStats(&after)
	if err != nil || len(req.Peers) != 0 {
		t.Fatalf("%d peers: %v", len(req.Peers), err)
	}
	if grown := int64(r.peak) - int64(before.HeapAlloc); grown > 32<<20 {
		t.Errorf("the heap grew by %d MiB for a report of %d MiB", grown>>20, len(body)>>20)
	}
}

// peakReader looks at the heap every MiB.
type peakReader struct {
	r    io.Reader
	n    int
	peak uint64
}

func (p *peakReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if p.n += n; p.n >= 1<<20 {
		p.n = 0
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		p.peak = max(p.peak, m.HeapAlloc)
	}
	return n, err
}
