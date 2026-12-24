package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/webhook"
)

func TestParseVersion(t *testing.T) {
	for s, want := range map[string]string{
		"1.2.3": "1.2.3", "v0.13.0": "0.13.0", "v10.0.999999": "10.0.999999",
		"": "", "dev": "", "sha-1234567": "", "v1.2": "", "1.2.3-rc1": "", "v0.13.0-2-gabcdef": "", "01.2.3": "", "1.2.3\n": "", "v1.2.1234567": "", " 1.2.3": "", "1.2.3/../..": "",
	} {
		if got, _ := parseVersion(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}

// github answers as api.github.com.
type github struct {
	status int
	body   string
	asked  []*http.Request
}

func (g *github) RoundTrip(r *http.Request) (*http.Response, error) {
	g.asked = append(g.asked, r)
	if g.status == 0 {
		return nil, errors.New("no route to host")
	}
	return &http.Response{StatusCode: g.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(g.body)), Request: r}, nil
}

func wantUpdates(t *testing.T, svc *Service, on bool) {
	t.Helper()
	if _, _, err := svc.UpdateSettings(context.Background(), func(s *Settings) error { s.UpdateCheck = on; return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateCheck(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := &github{status: http.StatusOK, body: `{"tag_name": "v0.14.0", "draft": false, "prerelease": false, "html_url": "https://example.test/", "body": "<script>"}`}
	svc.updates.client, svc.Version = &http.Client{Transport: g}, "0.13.0"
	now := time.Now()
	look := func(d time.Duration, asked int, want Update) {
		t.Helper()
		g.asked = nil
		_ = svc.checkUpdate(ctx, now.Add(d))
		if len(g.asked) != asked {
			t.Errorf("after %s: asked %d times, not %d", d, len(g.asked), asked)
		}
		got, err := svc.Update(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.At > 0 {
			got.At -= now.Unix()
		}
		if got != want {
			t.Errorf("after %s: %+v, want %+v", d, got, want)
		}
	}
	// Nobody is asked unless an administrator wants it, or without a version
	// to compare with.
	look(0, 0, Update{Current: "0.13.0"})
	wantUpdates(t, svc, true)
	svc.Version = "dev"
	look(0, 0, Update{})
	svc.Version = "0.13.0"
	found := Update{On: true, Current: "0.13.0", Latest: "0.14.0", Newer: true}
	look(0, 1, found)
	look(23*time.Hour, 0, found)

	// The request says nothing about this server.
	wantUpdates(t, svc, false)
	look(25*time.Hour, 0, Update{Current: "0.13.0"})
	wantUpdates(t, svc, true)
	found.At = 25 * 3600
	look(25*time.Hour, 1, found)
	r := g.asked[0]
	if r.Method != http.MethodGet || r.URL.String() != "https://api.github.com/repos/pcmerc/wireguard-simpleUI/releases/latest" || r.Body != nil ||
		len(r.Header) != 2 || r.Header.Get("User-Agent") != "wireguard-simpleUI" || r.Header.Get("Accept") != "application/vnd.github+json" {
		t.Errorf("%s %s %v", r.Method, r.URL, r.Header)
	}
	if u := found.URL(); u != "https://github.com/pcmerc/wireguard-simpleUI/releases/tag/v0.14.0" {
		t.Error(u)
	}

	// A failure keeps what is known, and it is tried again later.
	for _, bad := range []github{
		{status: 0}, {status: http.StatusForbidden, body: `{"message": "<b>"}`}, {status: http.StatusOK, body: "<html>"},
		{status: http.StatusOK, body: `{"tag_name": "v9.0.0", "prerelease": true}`}, {status: http.StatusOK, body: `{"tag_name": "v9.0.0", "draft": true}`},
		{status: http.StatusOK, body: `{"tag_name": "v9.0.0\"><script>"}`}, {status: http.StatusOK, body: `{"tag_name": "v9.0.0", "body": "` + strings.Repeat("x", maxReleaseBody) + `"}`},
	} {
		*g = bad
		svc.updates.tried = time.Time{}
		if err := svc.checkUpdate(ctx, now.Add(50*time.Hour)); err == nil || strings.Contains(err.Error(), "<") {
			t.Errorf("%.80s: %v", bad.body, err)
		}
		if u, err := svc.Update(ctx); err != nil || u.Err == "" || u.Latest != "0.14.0" {
			t.Errorf("%+v, %v", u, err)
		}
	}
	*g = github{status: http.StatusOK, body: `{"tag_name": "v0.13.0"}`}
	failed := found
	failed.Err = svc.updates.err.Error()
	look(53*time.Hour, 0, failed)
	look(54*time.Hour, 1, Update{On: true, Current: "0.13.0", Latest: "0.13.0", At: 54 * 3600})

	// Another server that uses the database does not ask as well, and a
	// clock that was set back does not stop it for long.
	b := &Service{Cfg: svc.Cfg, Store: svc.Store, Box: svc.Box, Log: svc.Log, Version: "0.12.0"}
	b.updates.client = &http.Client{Transport: g}
	g.asked = nil
	if err := b.checkUpdate(ctx, now.Add(55*time.Hour)); err != nil || len(g.asked) != 0 {
		t.Error(err, g.asked)
	}
	if u, err := b.Update(ctx); err != nil || !u.Newer {
		t.Error(u, err)
	}
	look(0, 1, Update{On: true, Current: "0.13.0", Latest: "0.13.0"})
}

func TestReleaseRedirects(t *testing.T) {
	c := releaseClient()
	for u, want := range map[string]bool{
		"https://api.github.com/repositories/1/releases/latest": true, "http://api.github.com/x": false, "https://example.test/x": false, "https://api.github.com.example.test/": false, "https://api.github.com:8443/": false,
	} {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.CheckRedirect(&http.Request{URL: p}, nil); (err == nil) != want {
			t.Errorf("%s: %v", u, err)
		}
	}
	if c.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "https", Host: releaseHost}}, make([]*http.Request, 4)) == nil {
		t.Error("no end")
	}
}

// Administrators are told once about each version, also over a restart.
func TestUpdateAlert(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	svc.Version = "0.13.0"
	mkChannel(t, svc, ChannelInput{Format: webhook.FormatJSON, Target: hook.address()})
	wantUpdates(t, svc, true)
	at := func(when, latest string, want ...string) {
		t.Helper()
		if latest != "" {
			if err := svc.Store.SaveRelease(ctx, store.Release{Version: latest, At: time.Now().Unix()}); err != nil {
				t.Fatal(err)
			}
		}
		if err := svc.checkAlerts(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got := openKinds(t, svc); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
		if err := svc.deliverAlerts(ctx); err != nil {
			t.Fatal(err)
		}
	}
	at("nothing known", "")
	at("this one", "0.13.0")
	at("a newer one", "0.14.0", "update_available 0.14.0")
	svc.alerts = alertState{}
	at("a restart", "", "update_available 0.14.0")
	at("the next", "0.14.1", "update_available 0.14.1")
	svc.Version, svc.alerts = "0.14.1", alertState{}
	at("installed", "")
	svc.Version = "0.13.0"
	at("back", "") // told before
	wantUpdates(t, svc, false)
	at("no longer wanted", "")
	got := hook.got()
	if len(got) != 2 {
		t.Fatal(got)
	}
	for i, v := range []string{"0.14.0", "0.14.1"} {
		if !strings.Contains(got[i], "Version "+v+" of wireguard-simpleUI is available.") || !strings.Contains(got[i], `"version":"`+v+`"`) || strings.Contains(got[i], "location") || strings.Contains(got[i], "0.13.0") {
			t.Error(got[i])
		}
	}
}

// Two servers of different versions with one database tell of a new one once,
// whichever of them stops without a word.
func TestUpdateAlertOfTwoServers(t *testing.T) {
	ctx := context.Background()
	a, b, hook, at := twoServers(t, 0)
	a.Version, b.Version = "0.13.0", "0.14.0"
	wantUpdates(t, a, true)
	if err := a.Store.SaveRelease(ctx, store.Release{Version: "0.14.0", At: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	minutes(t, at, 0, 30, []string{""}, a, b)
	a.running.id, a.alerts = "", alertState{} // killed, and started again
	minutes(t, at, 30, 60, []string{""}, a, b)
	b.Version = "0.13.0"
	minutes(t, at, 60, 90, []string{""}, a, b)
	b.Version = "0.14.0"
	at(90*time.Minute, b)
	at(100*time.Minute, b)
	minutes(t, at, 101, 120, nil, b)
	minutes(t, at, 120, 150, nil, a, b)
	if err := a.deliverAlerts(ctx); err != nil || len(hook.got()) != 1 {
		t.Error(hook.got(), err)
	}
}
