package core

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// A server applies soon what another one with the same database changed, so
// that a client that was deleted or got another key is not connected to it
// for minutes more, and its workers hear of it too.
func TestChangesOfAnotherServer(t *testing.T) {
	ctx := context.Background()
	for _, how := range []string{"disabled", "deleted", "a new key", "other locations", "a group's rules", "disabled while another was enabled"} {
		t.Run(how, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			a := mainService(t)
			dev, err := wg.NewDevice("mock", "wg0", t.TempDir()+"/run", false, a.Log)
			must(err)
			b := &Service{Cfg: a.Cfg, Store: a.Store, Box: a.Box, Device: dev, Firewall: firewall.NewManager(firewall.NewMemoryRunner(), a.Log), Log: a.Log}
			b.Collector = wg.NewCollector(dev, time.Second, time.Hour, a.Log)
			must(b.Init(ctx))
			g := &store.Group{Name: "staff", ClientQuota: -1}
			must(a.Store.CreateGroup(ctx, g))
			must(a.Store.SetLocationGroups(ctx, store.MainLocation, []string{g.ID, ""}))
			loc := join(t, a, mkLocation(t, a, "fra", g.ID), strings.Repeat("a", 64))
			c, other := mkClient(t, a, "laptop", g.ID), mkClient(t, a, "other", "")
			_, err = a.SetClientsEnabled(ctx, []*store.Client{other}, false, nil)
			must(err)
			must(b.Sync(ctx))
			must(a.applyLocks(ctx, time.Now())) // sees that b did something
			if !connected(t, b, c) {
				t.Fatal("not there")
			}
			filtered := func(svc *Service) bool {
				snap := svc.applied
				return len(snap.Peers) > 0 && snap.Peers[0].Filter
			}
			was, workers := b.applied, b.Changes()
			old := *c
			switch how {
			case "disabled":
				_, err = a.SetClientsEnabled(ctx, []*store.Client{c}, false, nil)
			case "deleted":
				_, err = a.DeleteClients(ctx, []*store.Client{c}, nil)
			case "a new key":
				err = a.RotateKeys(ctx, c, "")
			case "other locations":
				err = a.SetClientLocations(ctx, c, []string{loc.ID})
			case "a group's rules":
				_, err = a.UpdateGroup(ctx, g.ID, store.GroupFields{Name: "staff", ClientQuota: -1, Access: &store.GroupAccess{}}, store.GroupFields{Name: "staff", ClientQuota: -1, Access: &store.GroupAccess{Restricted: true}})
			default:
				// At the same moment, so the number and the time are as
				// they were.
				other, err = a.Store.GetClient(ctx, other.ID)
				must(err)
				_, err = a.SetClientsEnabled(ctx, []*store.Client{other}, true, nil)
				must(err)
				_, err = a.SetClientsEnabled(ctx, []*store.Client{c}, false, nil)
			}
			must(err)
			change, err := a.Store.LastChange(ctx)
			must(err)
			must(b.applyLocks(ctx, time.Now()))
			if how == "a group's rules" {
				if !filtered(b) || !connected(t, b, c) {
					t.Error("the rules do not hold on the other server")
				}
			} else if connected(t, b, &old) {
				t.Error("still connected to the other server")
			}
			select {
			case <-workers:
			default:
				t.Error("the workers of the other server were not told")
			}
			if b.applied == was {
				t.Fatal("nothing was applied")
			}
			// That is no change of its own, or they would go on for ever.
			for _, svc := range []*Service{a, b, a, b} {
				was := svc.applied
				must(svc.applyLocks(ctx, time.Now()))
				if svc.applied != was {
					t.Error("applied again without a change")
				}
			}
			if now, err := a.Store.LastChange(ctx); err != nil || now != change || now == "" {
				t.Errorf("%q, was %q: %v", now, change, err)
			}
		})
	}
}

// Servers that start for the first time at the same moment go on with one key
// pair, and one that does not belong together is repaired.
func TestServerKeyPair(t *testing.T) {
	ctx := context.Background()
	a := mainService(t)
	pair := func(when string) string {
		t.Helper()
		priv, err := a.serverPrivateKey(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := a.ServerPublicKey(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want, err := wg.PublicKey(priv); err != nil || pub != want {
			t.Errorf("%s: public key %q, of the private one %q (%v)", when, pub, want, err)
		}
		return pub
	}
	was := pair("at first")
	for range 4 {
		storetest.Exec(t, a.Store, `DELETE FROM app_settings`)
		var each sync.WaitGroup
		for range 4 {
			each.Go(func() {
				if err := (&Service{Cfg: a.Cfg, Store: a.Store, Box: a.Box, Log: a.Log}).Init(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		each.Wait()
		if now := pair("started together"); now == was {
			t.Error("the same key")
		}
	}
	other, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"UPDATE app_settings SET val = '" + other.Public + "'", "DELETE FROM app_settings"} {
		was := pair("before")
		storetest.Exec(t, a.Store, wrong+` WHERE name = 'server_public_key'`)
		if err := a.Init(ctx); err != nil {
			t.Fatal(err)
		}
		if now := pair("repaired"); now != was {
			t.Errorf("%s, was %s", now, was)
		}
	}

	// A new pair that is stored while servers start stays as it is.
	var log bytes.Buffer // the handler writes one line at a time
	starting := &Service{Cfg: a.Cfg, Store: a.Store, Box: a.Box, Log: slog.New(slog.NewTextHandler(&log, nil))}
	done := make(chan struct{})
	var starts sync.WaitGroup
	for range 4 {
		starts.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					if err := starting.Init(ctx); err != nil {
						t.Error(err)
						return
					}
				}
			}
		})
	}
	for range 40 {
		kp, err := wg.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := a.Box.SealString(kp.Private, "server:private_key")
		if err != nil {
			t.Fatal(err)
		}
		set, _, err := a.Store.GetSetting(ctx, settingsKey)
		if err != nil {
			t.Fatal(err)
		}
		was, _, err := a.Store.GetSetting(ctx, settingServerPrivate)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Store.TakeOverServer(ctx, &store.TakeOver{Name: settingsKey, Old: set, Had: true, Settings: set, KeyName: settingServerPrivate, KeyWas: was,
			Keys: map[string]string{settingServerPrivate: sealed, settingServerPublic: kp.Public}}); err != nil {
			t.Fatal(err)
		}
		if now := pair("stored meanwhile"); now != kp.Public {
			t.Errorf("%s, stored was %s", now, kp.Public)
		}
	}
	close(done)
	starts.Wait()
	if got := log.String(); got != "" {
		t.Errorf("corrected: %s", got)
	}

	// Without the private key, no other is made: the clients have its public one.
	storetest.Exec(t, a.Store, `DELETE FROM app_settings WHERE name = 'server_private_key'`)
	if err := a.Init(ctx); !errors.Is(err, ErrNoServerKey) {
		t.Error(err)
	}
}
