package core

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/webhook"
)

// Each of two servers with one database tells of what is wrong with itself,
// also when the other one has the same.
func TestAlertsEachServerForItself(t *testing.T) {
	a, b, _, at := twoServers(t, 0)
	a.wgErr, b.wgErr = errors.New("no device"), errors.New("no device")
	at(0, a, b)
	minutes(t, at, 2, 10, []string{"a: no device", "b: no device"}, a, b)
	for kind, own := range map[alertKey]bool{
		{AlertBackup, ""}: true, {AlertForward, ""}: true, {AlertNotApplied, store.MainLocation}: true,
		{AlertNotApplied, "x"}: false, {AlertOffline, "x"}: false, {AlertLocked, ""}: false, {AlertUpdate, "9.9.9"}: false,
	} {
		if kind.own() != own {
			t.Errorf("%v: own %v", kind, !own)
		}
	}
}

// A container that was killed, and made anew with another name, tells that the
// problem of the one before is over: that one never ran next to it, though its
// record is there for a while.
func TestAlertOfContainerMadeAnew(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	svc.Cfg.Cluster.Mode = ""
	mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	start := time.Now()
	run := func(host string, from, to time.Duration) {
		t.Helper()
		svc.running, svc.alerts = runningState{id: secure.RandomID()}, alertState{}
		for d := from; d < to; d += 30 * time.Second {
			at := start.Add(d)
			if err := svc.Store.MarkRunning(ctx, &store.Instance{ID: svc.running.id, Host: host, At: at.Unix()}); err != nil {
				t.Fatal(err)
			}
			if err := svc.checkAlerts(ctx, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	svc.backups.err = errors.New("disk full")
	run("0a1b2c", 0, 5*time.Minute)
	svc.backups.err = nil
	run("3d4e5f", 5*time.Minute, 20*time.Minute)
	if err := svc.deliverAlerts(ctx); err != nil || len(hook.got()) != 2 || len(openKinds(t, svc)) != 0 {
		t.Errorf("messages %q (%v), open %v", hook.got(), err, openKinds(t, svc))
	}
}

// A server that was off for a moment, and has no problem any more, tells that:
// the one that ran on does not end the alert first, without a message.
func TestAlertEndsAfterRestartBeside(t *testing.T) {
	ctx := context.Background()
	a, b, hook, at := twoServers(t, 0)
	a.backups.err = errors.New("disk full")
	minutes(t, at, 0, 10, []string{"a: disk full"}, a, b)
	a.markStopped(ctx)
	minutes(t, at, 10, 12, []string{"a: disk full"}, b)
	a.running, a.alerts, a.backups.err = runningState{}, alertState{}, nil
	minutes(t, at, 12, 17, []string{"a: disk full"}, a, b)
	at(17*time.Minute, a, b)
	minutes(t, at, 18, 20, nil, a, b)
	if err := a.deliverAlerts(ctx); err != nil || len(hook.got()) != 2 {
		t.Errorf("messages %q (%v)", hook.got(), err)
	}
}

// Whoever locks accounts again and again, with less than an hour between, is
// told of once.
func TestAlertLockedNowAndThen(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	u := &store.User{Username: "jo", Role: "user", PasswordHash: "x"}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for m := range 300 {
		at := start.Add(time.Duration(m) * time.Minute)
		if slices.Contains([]int{0, 40, 90, 200}, m) { // after 50 minutes at most, and after 109
			if err := svc.Store.RecordLoginFailure(ctx, u.ID, at.Add(30*time.Second).Unix()); err != nil {
				t.Fatal(err)
			}
		}
		if err := svc.checkAlerts(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.deliverAlerts(ctx); err != nil || len(hook.got()) != 2 {
		t.Errorf("messages %q (%v)", hook.got(), err)
	}
}
