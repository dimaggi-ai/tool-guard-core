package lexer

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// squeeze makes the readings comparable: Read keeps the length of the input.
func squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestMySQLServerRead(t *testing.T) {
	mysql57 := MySQLServer{family: mysqlFiveDigits, version: 50744}
	mysql84 := MySQLServer{family: mysqlSixDigits, version: 80406}
	maria114 := MySQLServer{family: mariaDB, version: 110408}
	cases := []struct {
		name, in                 string
		on57, on84, onMariaDB114 string
	}{
		{"no version", "SELECT /*! a */ b", "SELECT a b", "SELECT a b", "SELECT a b"},
		{"fewer than five digits is no version", "SELECT /*!8001 a */ b", "SELECT 8001 a b", "SELECT 8001 a b", "SELECT 8001 a b"},
		{"old version", "SELECT /*!50000 a */ b", "SELECT a b", "SELECT a b", "SELECT a b"},
		{"5.7 to 9.99 is not for MariaDB", "SELECT /*!50700 a */ b", "SELECT a b", "SELECT a b", "SELECT b"},
		{"8.0", "SELECT /*!80013 a */ b", "SELECT b", "SELECT a b", "SELECT b"},
		{"newer than every server", "SELECT /*!99999 a */ b", "SELECT b", "SELECT b", "SELECT b"},
		{"six digits, then space", "SELECT /*!080013 a */ b", "SELECT 3 a b", "SELECT a b", "SELECT b"},
		{"six digits, then text", "SELECT /*!110400a */ b", "SELECT 0a b", "SELECT 0a b", "SELECT a b"},
		{"six digits for a newer server", "SELECT /*!999999 a */ b", "SELECT b", "SELECT b", "SELECT b"},
		{"MariaDB opener", "SELECT /*M! a */ b", "SELECT b", "SELECT b", "SELECT a b"},
		{"MariaDB opener with a version", "SELECT /*M!100500 a */ b", "SELECT b", "SELECT b", "SELECT a b"},
		{"MariaDB opener with a newer version", "SELECT /*M!120000 a */ b", "SELECT b", "SELECT b", "SELECT b"},
		{"lower-case m is an ordinary comment", "SELECT /*m! a */ b", "SELECT /*m! a */ b", "SELECT /*m! a */ b", "SELECT /*m! a */ b"},
		{"quote in a skipped comment", "SELECT /*!80013 '*/ a -- ' */", "SELECT a", "SELECT '*/ a -- '", "SELECT a"},
		{"closer in a string of an executed comment", "SELECT /*!50000 '*/' */ a", "SELECT '*/' a", "SELECT '*/' a", "SELECT '*/' a"},
		{"comment in a skipped comment", "SELECT /*!99999 a /* b */ c */ d", "SELECT d", "SELECT d", "SELECT d"},
		{"comment opened by /*/ in a skipped comment", "SELECT /*!99999 a /*/ b */ c */ d", "SELECT d", "SELECT d", "SELECT d"},
		{"only one level in a skipped comment", "SELECT /*!99999 /* /* */ */ d */ e", "SELECT d */ e", "SELECT d */ e", "SELECT d */ e"},
		{"no nesting in the MariaDB opener on MySQL", "SELECT /*M!100500 /* a */ b */ c", "SELECT b */ c", "SELECT b */ c", "SELECT /* a */ b c"},
		{"skipped comment in an executed one", "SELECT /*!50000 a /*!99999 b */ c */ d", "SELECT a c d", "SELECT a c d", "SELECT a c d"},
		{"line comments", "SELECT a -- b '\n, c # d '\n, e", "SELECT a , c , e", "SELECT a , c , e", "SELECT a , c , e"},
		{"control character after two dashes", "SELECT a --\x01 b '\n, c", "SELECT a , c", "SELECT a , c", "SELECT a , c"},
		{"two dashes and a digit", "SELECT 1--1", "SELECT 1--1", "SELECT 1--1", "SELECT 1--1"},
		{"opener in a string", "SELECT '/*!50000 a */'", "SELECT '/*!50000 a */'", "SELECT '/*!50000 a */'", "SELECT '/*!50000 a */'"},
	}
	for _, tc := range cases {
		for _, s := range []struct {
			name   string
			server MySQLServer
			want   string
		}{
			{"MySQL 5.7", mysql57, tc.on57},
			{"MySQL 8.4", mysql84, tc.on84},
			{"MariaDB 11.4", maria114, tc.onMariaDB114},
		} {
			t.Run(tc.name+"/"+s.name, func(t *testing.T) {
				got, err := s.server.Read(tc.in, MySQLOptions)
				if err != nil {
					t.Fatalf("Read(%q): %v", tc.in, err)
				}
				if len(got) != len(tc.in) || strings.Count(got, "\n") != strings.Count(tc.in, "\n") {
					t.Errorf("Read(%q) = %q: length or lines changed", tc.in, got)
				}
				if squeeze(got) != s.want {
					t.Errorf("Read(%q) = %q, want %q", tc.in, squeeze(got), s.want)
				}
			})
		}
	}
}

func TestMySQLServerReadUnclosed(t *testing.T) {
	server := MySQLServer{family: mysqlSixDigits, version: 80406}
	for _, in := range []string{
		"SELECT /* a", "SELECT /*/", "SELECT /*! a", "SELECT /*!50000 a", "SELECT /*!99999 a",
		"SELECT /*!99999 a /* b */", "SELECT /*!99999 a /* b", "SELECT /*M! a",
		"SELECT 'a", `SELECT 'a\'`, `SELECT "a`, `SELECT "a\"`, "SELECT `a",
	} {
		_, err := server.Read(in, MySQLOptions)
		var unclosed UnclosedError
		if !errors.As(err, &unclosed) {
			t.Errorf("Read(%q) error = %v, want UnclosedError", in, err)
		}
	}
	if got, err := server.Read(`SELECT "a\"`, MySQLANSIOptions); err != nil || got != `SELECT "a\"` {
		t.Errorf("ANSI_QUOTES: got %q, %v", got, err)
	}
}

// TestMySQLServersCoverEveryVersion compares the chosen servers with every
// server version from 5.1.0 to 12.99.99 in the steps where a reading can
// change: no server may read the input in a way the chosen ones do not.
func TestMySQLServersCoverEveryVersion(t *testing.T) {
	inputs := []string{
		"SELECT 1",
		"a /*!50100 b */ /*!50101 c */ /*!50700 d */ /*!80013 e */ /*!100500 f */ /*!100500g */",
		"a /*M! b */ /*M!100500 c */ /*M!50800 d */ /*!99999 e */ /*!100000 f */ /*!080013 g */",
		"/*!40101 SET */ a /*!99999 '*/ b -- ' */",
		"'/*!80013 ' /*!80014 a */ ` /*!80015 `",
	}
	for _, in := range inputs {
		servers, err := MySQLServers(in)
		if err != nil {
			t.Fatalf("MySQLServers(%q): %v", in, err)
		}
		chosen := map[string]bool{}
		for _, s := range servers {
			reading, err := s.Read(in, MySQLOptions)
			if err != nil {
				t.Fatalf("Read(%q): %v", in, err)
			}
			chosen[reading] = true
		}
		for family := mysqlSixDigits; family <= mariaDB; family++ {
			for version := oldestMySQLVersion; version < 130000; version++ {
				reading, err := MySQLServer{family: family, version: version}.Read(in, MySQLOptions)
				if err != nil {
					t.Fatalf("Read(%q) as %d/%d: %v", in, family, version, err)
				}
				if !chosen[reading] {
					t.Fatalf("server %d/%d reads %q as %q, which no chosen server does", family, version, in, reading)
				}
			}
		}
	}
}

func TestMySQLServersBound(t *testing.T) {
	input := func(versions int) string {
		var b strings.Builder
		for i := range versions {
			fmt.Fprintf(&b, "/*!%d a */ ", 80001+i)
		}
		return b.String()
	}
	// The oldest version counts too.
	if _, err := MySQLServers(input(maxMySQLVersions - 1)); err != nil {
		t.Errorf("%d versions: %v", maxMySQLVersions-1, err)
	}
	if _, err := MySQLServers(input(maxMySQLVersions)); !errors.Is(err, ErrTooManyMySQLVersions) {
		t.Errorf("%d versions: error = %v, want ErrTooManyMySQLVersions", maxMySQLVersions, err)
	}
	if servers, err := MySQLServers("SELECT /* a */ 1"); err != nil || len(servers) != 1 {
		t.Errorf("no version comment: %d servers, %v; want 1", len(servers), err)
	}
}
