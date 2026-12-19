package store

import (
	"strings"
	"testing"
)

// MySQL sessions get a strict sql_mode added to the server's, unless the
// DSN sets sql_mode itself (which Open then checks).
func TestStrictMySQLDSN(t *testing.T) {
	c, err := strictMySQL("wgsui:secret@tcp(db:3306)/wgsui?parseTime=true")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Params["sql_mode"]; !strings.Contains(got, "STRICT_ALL_TABLES") || !strings.Contains(got, "@@SESSION.sql_mode") {
		t.Fatalf("sql_mode = %q", got)
	}
	if c.User != "wgsui" || c.Passwd != "secret" || c.Addr != "db:3306" || c.DBName != "wgsui" || !c.ParseTime {
		t.Fatalf("DSN not kept: %+v", c)
	}
	c, err = strictMySQL("wgsui:secret@tcp(db:3306)/wgsui?SQL_MODE=%27TRADITIONAL%27")
	if err != nil {
		t.Fatal(err)
	}
	if _, set := c.Params["sql_mode"]; set || c.Params["SQL_MODE"] != "'TRADITIONAL'" {
		t.Fatalf("own sql_mode replaced: %v", c.Params)
	}
	if _, err := strictMySQL("not a dsn"); err == nil {
		t.Fatal("bad DSN accepted")
	}
}
