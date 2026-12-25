package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// instancePrefix starts the names of the settings in which running
// services record that they are running. Backups leave them out.
const instancePrefix = "instance:"

// Instance is a running service using the database.
type Instance struct {
	ID   string `json:"-"`
	Host string `json:"host"`
	PID  int    `json:"pid"`
	// Space tells apart hosts of the same name, starts of the same host, and
	// containers: a process id means something only where it is the same.
	// Empty from versions before 0.14.4.
	Space string `json:"space,omitempty"`
	// At is when it last recorded that it runs (Unix seconds).
	At int64 `json:"at"`
}

// MarkRunning records that the service in runs, at in.At. It waits for a
// restore (Import) in progress: a service that records before it reads the
// database then reads the restored data, or the restore sees the record.
func (s *Store) MarkRunning(ctx context.Context, in *Instance) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.setSetting(ctx, tx, instancePrefix+in.ID, string(b)) })
}

// MarkStopped removes the record of a service that stops.
func (s *Store) MarkStopped(ctx context.Context, id string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM app_settings WHERE name = ?`, instancePrefix+id)
	return err
}

// Instances returns the services that recorded that they run, including
// ones that stopped without removing their record.
func (s *Store) Instances(ctx context.Context) ([]*Instance, error) {
	return s.instances(ctx, s.db)
}

func (s *Store) instances(ctx context.Context, q querier) ([]*Instance, error) {
	rows, err := s.query(ctx, q, `SELECT name, val FROM app_settings WHERE name LIKE ?`, instancePrefix+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Instance
	for rows.Next() {
		var name, val string
		if err := rows.Scan(&name, &val); err != nil {
			return nil, err
		}
		in := &Instance{}
		if !strings.HasPrefix(name, instancePrefix) || json.Unmarshal([]byte(val), in) != nil {
			continue
		}
		in.ID = strings.TrimPrefix(name, instancePrefix)
		out = append(out, in)
	}
	return out, rows.Err()
}

// PurgeInstances removes the records of services that have not recorded
// that they run since before.
func (s *Store) PurgeInstances(ctx context.Context, before int64) error {
	all, err := s.Instances(ctx)
	if err != nil {
		return err
	}
	for _, in := range all {
		if in.At < before {
			if err := s.MarkStopped(ctx, in.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// isPassingRow reports whether an app_settings row records a running service,
// the latest release or the last change, which backups leave out.
func isPassingRow(row map[string]any) bool {
	name, _ := row["name"].(string)
	return strings.HasPrefix(name, instancePrefix) || name == releaseSetting || name == changeSetting
}
