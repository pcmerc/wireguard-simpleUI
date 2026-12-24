package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// When an administrator turns it on, the server asks GitHub once a day which
// release is the latest, and tells the administrators when it is newer than
// this program. Nothing is downloaded or installed, and the request says
// nothing about this server.

const (
	releaseHost = "api.github.com"
	releaseAPI  = "https://" + releaseHost + "/repos/pcmerc/wireguard-simpleUI/releases/latest"
	releasePage = "https://github.com/pcmerc/wireguard-simpleUI/releases/tag/v"

	updateTick    = time.Minute
	updateEvery   = 24 * time.Hour
	updateRetry   = 4 * time.Hour // after a failure
	updateTimeout = 30 * time.Second
	// maxReleaseBody bounds the answer, which has the notes of the release.
	maxReleaseBody = 4 << 20
)

// Update is what is known about newer versions.
type Update struct {
	On      bool   // whether the server looks for them
	Current string // the version of this program; "": it is none that was released
	Latest  string // that was found; "": none yet
	Newer   bool   // than Current
	At      int64  // when it was found
	Err     string // why the last attempt failed
}

// URL is the page about the version Latest.
func (u Update) URL() string { return releasePage + u.Latest }

type updateState struct {
	mu     sync.Mutex
	client *http.Client // nil: releaseClient
	tried  time.Time    // when it failed last; zero: it did not
	err    error
}

var releaseRe = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

// parseVersion returns the version s, with and without a "v", as text and
// numbers; "" when it is not one of a release.
func parseVersion(s string) (string, [3]int) {
	var n [3]int
	m := releaseRe.FindStringSubmatch(s)
	if m == nil {
		return "", n
	}
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	return fmt.Sprintf("%d.%d.%d", n[0], n[1], n[2]), n
}

// Update returns what is known about newer versions.
func (svc *Service) Update(ctx context.Context) (Update, error) {
	var u Update
	var mine, latest [3]int
	u.Current, mine = parseVersion(svc.Version)
	s, err := svc.Settings(ctx)
	if err != nil {
		return u, err
	}
	if u.On = s.UpdateCheck && u.Current != ""; !u.On {
		return u, nil
	}
	r, err := svc.Store.Release(ctx)
	if err != nil {
		return u, err
	}
	if u.Latest, latest = parseVersion(r.Version); u.Latest != "" {
		u.At, u.Newer = r.At, slices.Compare(latest[:], mine[:]) > 0
	}
	svc.updates.mu.Lock()
	defer svc.updates.mu.Unlock()
	if svc.updates.err != nil {
		u.Err = svc.updates.err.Error()
	}
	return u, nil
}

func (svc *Service) watchUpdate(ctx context.Context) {
	t := time.NewTicker(updateTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := svc.checkUpdate(ctx, time.Now()); err != nil && ctx.Err() == nil {
				svc.Log.Warn("looking for a new version failed", "err", err)
			}
		}
	}
}

// checkUpdate looks up the latest release if that is wanted and due.
func (svc *Service) checkUpdate(ctx context.Context, now time.Time) error {
	u, err := svc.Update(ctx)
	if err != nil {
		return err
	}
	st := &svc.updates
	if !u.On {
		st.mu.Lock()
		st.tried, st.err = time.Time{}, nil
		st.mu.Unlock()
		return nil
	}
	since := func(t time.Time, d time.Duration) bool { return !now.Before(t) && now.Sub(t) < d }
	st.mu.Lock()
	tried, client := st.tried, st.client
	st.mu.Unlock()
	if u.Latest != "" && since(time.Unix(u.At, 0), updateEvery) || since(tried, updateRetry) {
		return nil
	}
	if client == nil {
		client = releaseClient()
		defer client.CloseIdleConnections()
	}
	v, err := latestRelease(ctx, client)
	if err == nil {
		err = svc.Store.SaveRelease(ctx, store.Release{Version: v, At: now.Unix()})
	}
	st.mu.Lock()
	st.tried, st.err = time.Time{}, err
	if err != nil {
		st.tried = now
	}
	st.mu.Unlock()
	if err == nil && v != u.Latest {
		svc.Log.Info("the latest version was looked up", "latest", v, "current", u.Current)
	}
	return err
}

func releaseClient() *http.Client {
	return &http.Client{Timeout: updateTimeout, Transport: http.DefaultTransport.(*http.Transport).Clone(), CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || r.URL.Host != releaseHost {
			return errors.New("unexpected redirect")
		}
		return nil
	}}
}

// latestRelease asks for the latest release. Only its number is taken from
// the answer, and nothing else in it is kept or shown.
func latestRelease(ctx context.Context, client *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseAPI, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "wireguard-simpleUI")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %d %s", releaseHost, resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	var r struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseBody)).Decode(&r); err != nil {
		return "", fmt.Errorf("%s gave an answer that cannot be read", releaseHost)
	}
	v, _ := parseVersion(r.Tag)
	if v == "" || r.Draft || r.Prerelease {
		return "", fmt.Errorf("%s named no released version", releaseHost)
	}
	return v, nil
}
