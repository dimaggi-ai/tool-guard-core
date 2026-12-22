package lexer

import (
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Version comments in MySQL and MariaDB.
//
// `/*!80013 ... */` is SQL for a server that is at least version 8.0.13 and a
// comment for an older one, and MariaDB has rules of its own. The guard does
// not know which server runs the statement, so it reads the input as each of
// them would. The rules below follow the servers' own lexers (sql/sql_lex.cc
// in MySQL 5.7 and 8.4 and in MariaDB 10.6 and 11.4).

// mysqlFamily names one set of rules for the number in a version comment.
type mysqlFamily uint8

const (
	// mysqlSixDigits: six digits when whitespace follows them, else five
	// (MySQL 8.4).
	mysqlSixDigits mysqlFamily = iota
	// mysqlFiveDigits: always five digits (MySQL 5.7).
	mysqlFiveDigits
	// mariaDB: five or six digits, and `/*M!` as a second opener.
	mariaDB
)

const (
	// oldestMySQLVersion is the oldest server the readings cover: 5.1.0.
	// Every such server executes a comment with this version or a lower one.
	oldestMySQLVersion = 50100
	// MariaDB takes a `/*!` comment in this range for syntax of MySQL 5.7 and
	// later and does not execute it. `/*M!` is not affected.
	mariaDBForeignFrom = 50700
	mariaDBForeignTo   = 99999
	// maxMySQLVersions bounds the work for one input.
	maxMySQLVersions = 16
)

// ErrTooManyMySQLVersions reports an input whose version comments name more
// server versions than MySQLServers follows.
var ErrTooManyMySQLVersions = errors.New("too many different versions in version comments")

// MySQLServer is one server whose reading of an input can differ from that of
// the other servers.
type MySQLServer struct {
	family  mysqlFamily
	version int
}

// MySQLServers returns servers that together show every reading of s: for each
// family the oldest version, and every version that s names in a comment. A
// server between two named versions reads s like the lower one.
func MySQLServers(s string) ([]MySQLServer, error) {
	oldest := MySQLServer{family: mysqlSixDigits, version: oldestMySQLVersion}
	if !strings.Contains(s, "/*!") && !strings.Contains(s, "/*M!") {
		return []MySQLServer{oldest}, nil
	}
	seen := map[int]struct{}{oldestMySQLVersion: {}}
	for i := 0; i < len(s); i++ {
		if s[i] != '/' || !strings.HasPrefix(s[i:], "/*") {
			continue
		}
		for family := mysqlSixDigits; family <= mariaDB; family++ {
			c := MySQLServer{family: family}.versionComment(s[i:])
			if c.version > oldestMySQLVersion {
				seen[c.version] = struct{}{}
			}
		}
		if len(seen) > maxMySQLVersions {
			return nil, ErrTooManyMySQLVersions
		}
	}
	versions := make([]int, 0, len(seen))
	for v := range seen {
		versions = append(versions, v)
	}
	sort.Ints(versions)
	servers := make([]MySQLServer, 0, 3*len(versions))
	for family := mysqlSixDigits; family <= mariaDB; family++ {
		for _, v := range versions {
			servers = append(servers, MySQLServer{family: family, version: v})
		}
	}
	return servers, nil
}

// versionComment is what a server makes of a comment opener.
type versionComment struct {
	marker  int  // bytes the server consumes: the opener and the version
	version int  // 0 when the comment names no version
	special bool // false for an ordinary comment
	execute bool // the body is SQL
}

// versionComment reads the opener at the start of s, which begins with `/*`.
func (v MySQLServer) versionComment(s string) versionComment {
	marker, mariaDBOnly := 0, false
	switch {
	case strings.HasPrefix(s, "/*!"):
		marker = 3
	case strings.HasPrefix(s, "/*M!") && v.family == mariaDB:
		marker, mariaDBOnly = 4, true
	default:
		return versionComment{}
	}
	digits := 0
	for marker+digits < len(s) && digits < 6 && isDigit(s[marker+digits]) {
		digits++
	}
	if digits < 5 {
		return versionComment{marker: marker, special: true, execute: true}
	}
	if digits == 6 && v.family != mariaDB {
		end := marker + digits
		if v.family == mysqlFiveDigits || end == len(s) || !isSpace(s[end]) {
			digits = 5
		}
	}
	version, _ := strconv.Atoi(s[marker : marker+digits]) // five or six digits
	foreign := v.family == mariaDB && !mariaDBOnly &&
		version >= mariaDBForeignFrom && version <= mariaDBForeignTo
	return versionComment{
		marker:  marker + digits,
		version: version,
		special: true,
		execute: version <= v.version && !foreign,
	}
}

// Read returns s as the server reads it, with the same length and the same
// lines: spaces replace line comments, version comments the server skips, and
// the opener and the closer of those it executes. After two minus signs the
// first space is a plus sign. The server reads `1 --/*!50000 2*/` as 1 - (-2),
// and with a space the rest of the line would be a comment. Ordinary block
// comments, strings and identifiers stay as they are. opts selects the string rules
// (MySQLOptions or MySQLANSIOptions). Any unclosed construct is an
// UnclosedError, and the result keeps the text from there on.
func (v MySQLServer) Read(s string, opts Options) (string, error) {
	out := []byte(s)
	sc := scanner{s: s, opts: &opts}
	blank := func(from, to int) {
		blankBytes(out[from:to])
		if from < to && strings.HasSuffix(string(out[max(from-2, 0):from]), "--") {
			out[from] = '+'
		}
	}
	executing := false
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "/*"):
			comment := v.versionComment(s[i:])
			if comment.execute {
				blank(i, i+comment.marker)
				executing = true
				i += comment.marker
				continue
			}
			end, ok := mysqlCommentEnd(s, i, comment.special)
			if !ok {
				return string(out), errUnclosedComment
			}
			if comment.special || strings.HasPrefix(s[i:], "/*M!") {
				blank(i, end)
			}
			i = end
		case executing && strings.HasPrefix(s[i:], "*/"):
			blank(i, i+2)
			executing = false
			i += 2
		default:
			el, err := sc.next(i)
			if err != nil {
				return string(out), err
			}
			if el.kind == elemComment {
				blank(i, el.end)
			}
			i = el.end
		}
	}
	if executing {
		return string(out), errUnclosedExecComment
	}
	return string(out), nil
}

// mysqlCommentEnd returns the index after the comment that starts at s[i].
// Quotes mean nothing inside it. The first `*/` closes it, except that a
// skipped version comment (nested) may hold ordinary comments, one level deep.
func mysqlCommentEnd(s string, i int, nested bool) (int, bool) {
	i += 2
	for {
		end := strings.Index(s[i:], "*/")
		if end < 0 {
			return 0, false
		}
		// The slice ends after the star, so that `/*/` counts as an opener.
		inner := -1
		if nested {
			inner = strings.Index(s[i:i+end+1], "/*")
		}
		if inner < 0 {
			return i + end + 2, true
		}
		i += inner + 2
		end = strings.Index(s[i:], "*/")
		if end < 0 {
			return 0, false
		}
		i += end + 2
	}
}
