package store

import (
	"slices"
	"testing"
)

func TestHosts(t *testing.T) {
	for _, c := range []struct {
		driver, dsn string
		want        []string
	}{
		{"sqlite", "", nil},
		{"postgres", "postgres://u:p@db.example.com:5432/x", []string{"db.example.com"}},
		{"postgres", "postgres://u:p@10.0.0.1,10.0.0.2/x?sslmode=disable", []string{"10.0.0.1", "10.0.0.2"}},
		{"postgres", "host=/run/postgresql dbname=x", nil},
		{"mysql", "u:p@tcp(db.example.com:3306)/x", []string{"db.example.com"}},
		{"mysql", "u:p@tcp([fd00::1]:3306)/x", []string{"fd00::1"}},
		{"mysql", "u:p@unix(/run/mysqld/mysqld.sock)/x", nil},
		{"mysql", "not a dsn", nil},
	} {
		if got := Hosts(c.driver, c.dsn); !slices.Equal(got, c.want) {
			t.Errorf("%s %q: %v, want %v", c.driver, c.dsn, got, c.want)
		}
	}
}
