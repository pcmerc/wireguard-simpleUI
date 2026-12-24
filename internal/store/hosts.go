package store

import (
	"net"
	"slices"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
)

// Hosts returns the hosts that the database with dsn is on: none for a file
// or a local socket.
func Hosts(driver, dsn string) []string {
	var hosts []string
	switch driver {
	case "postgres":
		c, err := pgx.ParseConfig(dsn)
		if err != nil {
			return nil
		}
		hosts = append(hosts, c.Host)
		for _, f := range c.Fallbacks {
			hosts = append(hosts, f.Host)
		}
	case "mysql":
		c, err := mysql.ParseDSN(dsn)
		if err != nil || !strings.HasPrefix(c.Net, "tcp") {
			return nil
		}
		host, _, err := net.SplitHostPort(c.Addr)
		if err != nil {
			host = c.Addr
		}
		hosts = append(hosts, host)
	}
	var out []string
	for _, h := range hosts {
		if h != "" && !strings.HasPrefix(h, "/") && !strings.HasPrefix(h, "@") && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}
