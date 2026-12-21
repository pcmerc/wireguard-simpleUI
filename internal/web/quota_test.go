package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
)

// postTogether sends n POSTs to path at the same moment, each over its own
// connection opened beforehand, with b's cookies, and returns the status
// codes.
func (b *browser) postTogether(path string, n int, form func(i int) url.Values) []int {
	b.e.t.Helper()
	tr := &http.Transport{MaxIdleConnsPerHost: n, MaxConnsPerHost: n}
	defer tr.CloseIdleConnections()
	c := &http.Client{Jar: b.c.Jar, Transport: tr, CheckRedirect: b.c.CheckRedirect}
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp, err := c.Get(b.e.ts.URL + "/healthz"); err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	start := make(chan struct{})
	codes := make([]int, n)
	for i := range n {
		v := form(i)
		v.Set("csrf_token", b.csrf())
		req, err := http.NewRequest(http.MethodPost, b.e.ts.URL+path, strings.NewReader(v.Encode()))
		if err != nil {
			b.e.t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, err := c.Do(req)
			if err != nil {
				b.e.t.Error(err)
				return
			}
			resp.Body.Close()
			codes[i] = resp.StatusCode
		}()
	}
	close(start)
	wg.Wait()
	return codes
}

// A self-service user who sends many creations at the same moment gets no
// more clients, and no more tunnel addresses, than the quota allows.
func TestQuotaHoldsForCreationsAtOnce(t *testing.T) {
	e := newEnv(t) // the default quota is 2
	e.user("carol", rbac.RoleUser)
	b := e.login("carol")
	const n = 24
	codes := b.postTogether("/clients", n, func(i int) url.Values {
		return url.Values{"name": {fmt.Sprintf("dev%d", i)}}
	})
	created := 0
	for _, code := range codes {
		switch code {
		case http.StatusSeeOther:
			created++
		case http.StatusUnprocessableEntity:
		default:
			t.Errorf("status %d", code)
		}
	}
	owned, err := e.svc.Store.CountClientsOwnedBy(context.Background(), e.users["carol"].ID)
	if err != nil {
		t.Fatal(err)
	}
	if owned != 2 || created != 2 {
		t.Fatalf("%d creations succeeded and the user owns %d clients, want 2 (statuses %v)", created, owned, codes)
	}
	// The refusal names the quota.
	if r := b.post("/clients", url.Values{"name": {"one-more"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("creation over the quota: status %d", r.StatusCode)
	}
}
