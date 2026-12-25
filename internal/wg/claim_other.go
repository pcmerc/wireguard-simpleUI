//go:build !linux

package wg

// Elsewhere there are no interfaces to serve, only the mock device.
func claim(string) (string, error)    { return "", nil }
func claimant(string) (string, error) { return "", nil }
func servedBy(string) string          { return "" }
