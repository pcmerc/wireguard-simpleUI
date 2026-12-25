//go:build !linux

package wg

// Elsewhere there are no interfaces to serve, only the mock device.
func claim(string) (string, error)     { return "", nil }
func claimedBy(string) (string, error) { return "", nil }
func unclaim(string)                   {}
