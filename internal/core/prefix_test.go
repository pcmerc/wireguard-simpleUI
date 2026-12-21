package core

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
)

// Networks written as IPv4-mapped IPv6 are stored as the IPv4 networks they
// are, or refused: never stored as an invalid prefix that breaks the
// client's configuration.
func TestClientNetworksMappedIPv4(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	in := ClientInput{Name: "mapped", Enabled: true, Keepalive: -1,
		RoutedIPs: []string{"::ffff:172.16.0.0/120"}, FilterEnabled: true, FilterRules: []string{"::ffff:10.0.0.0/104 tcp 22"}}
	c, err := svc.CreateClient(ctx, in, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.RoutedIPs, []string{"172.16.0.0/24"}) || !slices.Equal(c.FilterRules, []string{"10.0.0.0/8 tcp 22"}) {
		t.Fatalf("stored routed %v, filter %v", c.RoutedIPs, c.FilterRules)
	}
	for _, bad := range []ClientInput{
		{Name: "a", Enabled: true, Keepalive: -1, AllowedIPs: []string{"::ffff:10.8.0.5/16"}},
		{Name: "r", Enabled: true, Keepalive: -1, RoutedIPs: []string{"::ffff:172.16.0.0/32", "172.17.0.0/24"}},
		{Name: "f", Enabled: true, Keepalive: -1, FilterEnabled: true, FilterRules: []string{"::ffff:10.0.0.5/40 tcp 22"}},
	} {
		var ve *ValidationError
		if c, err := svc.CreateClient(ctx, bad, ""); !errors.As(err, &ve) {
			t.Errorf("%s: created %+v, %v; want a validation error", bad.Name, c, err)
		}
	}
}
