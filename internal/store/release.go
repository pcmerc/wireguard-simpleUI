package store

import (
	"context"
	"encoding/json"
)

// releaseSetting is the name of the app_settings row with the latest release.
// Backups leave it out: it is looked up again.
const releaseSetting = "release"

// Release is the latest release of this program, as known At (Unix seconds).
type Release struct {
	Version string `json:"version"` // such as 1.2.3
	At      int64  `json:"at"`
}

// Release returns the latest release that is known; the zero value: none.
func (s *Store) Release(ctx context.Context) (Release, error) {
	var r Release
	v, ok, err := s.GetSetting(ctx, releaseSetting)
	if err != nil || !ok || json.Unmarshal([]byte(v), &r) != nil {
		return Release{}, err
	}
	return r, nil
}

func (s *Store) SaveRelease(ctx context.Context, r Release) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.SetSetting(ctx, releaseSetting, string(b))
}
