package cluster

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

var (
	errStatus      = errors.New("cluster: invalid report")
	errStatusValue = errors.New("cluster: a value of the report is too large")
)

// valueReader fails when more than maxStatusValue bytes are read between two
// calls of next: what a JSON decoder holds in memory at once.
type valueReader struct {
	r    io.Reader
	left int
}

func (v *valueReader) next() { v.left = maxStatusValue }

func (v *valueReader) Read(p []byte) (int, error) {
	if v.left <= 0 {
		return 0, errStatusValue
	}
	n, err := v.r.Read(p[:min(len(p), v.left)])
	v.left -= n
	return n, err
}

// readStatus reads a worker's report from r. A worker is not trusted with
// this server's memory: the statistics are read one client at a time, so
// that a report never takes much more of it than its own size, those that
// say nothing (no valid key, or counters below zero) are left out, and
// no more than maxPeers clients are taken in.
func readStatus(r io.Reader, maxPeers int) (*statusRequest, error) {
	v := &valueReader{r: r}
	v.next()
	dec := json.NewDecoder(v)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errStatus
	}
	var (
		req            statusRequest
		peers, removed int
	)
	for dec.More() {
		v.next()
		name, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch name {
		case "version":
			err = dec.Decode(&req.Version)
		case "implementation":
			err = dec.Decode(&req.Implementation)
		case "applied":
			err = dec.Decode(&req.Applied)
		case "error":
			err = dec.Decode(&req.Error)
		case "limits_error":
			err = dec.Decode(&req.LimitsError)
		case "time":
			err = dec.Decode(&req.Time)
		case "run":
			err = dec.Decode(&req.Run)
		case "seq":
			err = dec.Decode(&req.Seq)
		case "peers":
			err = readList(dec, v, &peers, maxPeers, func(p peerStat) {
				if p.valid() {
					req.Peers = append(req.Peers, p)
				}
			})
		case "removed":
			err = readList(dec, v, &removed, core.MaxReportRemoved, func(p removedStat) {
				if p.valid() {
					req.Removed = append(req.Removed, p)
				}
			})
		default: // of a later version
			err = skipValue(dec, v)
		}
		if err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil { // }
		return nil, err
	}
	return &req, nil
}

func (p *peerStat) valid() bool { return wg.ValidKey(p.PublicKey) && p.Rx >= 0 && p.Tx >= 0 }

// readList reads a list, or null, and calls add with each entry up to the
// limit, which n counts.
func readList[T any](dec *json.Decoder, v *valueReader, n *int, limit int, add func(T)) error {
	t, err := dec.Token()
	if err != nil || t == nil { // null
		return err
	}
	if t != json.Delim('[') {
		return errStatus
	}
	for dec.More() {
		if *n++; *n > limit {
			if err := skipValue(dec, v); err != nil {
				return err
			}
			continue
		}
		v.next()
		var e T
		if err := dec.Decode(&e); err != nil {
			return err
		}
		add(e)
	}
	_, err = dec.Token() // ]
	return err
}

// skipValue reads over the next value of dec without keeping it.
func skipValue(dec *json.Decoder, v *valueReader) error {
	for depth := 0; ; {
		v.next()
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}
