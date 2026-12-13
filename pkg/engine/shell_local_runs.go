package engine

import (
	"net/netip"
	"os"
	"strings"
	"sync"
)

// Commands that run their text on this machine later or elsewhere in
// form: ssh to the machine itself runs its remote command here, and a
// crontab read from standard input holds the commands cron runs.

// sshRest is the rest reader of ssh: HOST [COMMAND…]. The command of an
// ssh call to this machine (localhost, a loopback address, its own host
// name) runs here, with the words joined by spaces as the remote shell
// reads them. The command of another host is not this machine's.
func sshRest(argv []string, j int) []wrapperText {
	if j+1 >= len(argv) || !sshLocalHost(argv[j]) {
		return nil
	}
	return []wrapperText{{i: j + 1, n: len(argv) - j - 1, space: true, opt: "remote command"}}
}

// sshLocalHosts are this machine's host names, lower case.
var sshLocalHosts = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{"localhost": true, "localhost.localdomain": true, "ip6-localhost": true, "ip6-loopback": true}
	if h, err := os.Hostname(); err == nil && h != "" {
		h = strings.ToLower(h)
		m[h] = true
		if short, _, ok := strings.Cut(h, "."); ok {
			m[short] = true
		}
	}
	return m
})

// sshLocalHost reports whether the ssh destination d ([user@]host or
// ssh://[user@]host[:port]) names this machine.
func sshLocalHost(d string) bool {
	if strings.Contains(d, wrapperMark) {
		return false
	}
	d = strings.TrimPrefix(d, "ssh://")
	if k := strings.LastIndexByte(d, '@'); k >= 0 {
		d = d[k+1:]
	}
	if strings.HasPrefix(d, "[") {
		if k := strings.IndexByte(d, ']'); k > 0 {
			d = d[1:k]
		}
	} else if strings.Count(d, ":") == 1 {
		d, _, _ = strings.Cut(d, ":")
	}
	d = strings.TrimSuffix(strings.ToLower(d), ".")
	if a, err := netip.ParseAddr(d); err == nil {
		return a.IsLoopback() || a.IsUnspecified()
	}
	return sshLocalHosts()[d]
}

// cronTexts reads a crontab for the commands cron runs: each line that is
// not a comment or a variable setting, after its five time fields or its
// @ keyword. A SHELL setting makes the table unread, and so does a "%" in
// a command: cron gives the text after it to the command as input.
func cronTexts(ws []string) ([]string, bool) {
	var texts []string
	ok := true
	for _, line := range strings.Split(ws[0], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if k := strings.IndexByte(line, '='); k > 0 && !strings.ContainsAny(line[:k], " \t") {
			if strings.TrimSpace(line[:k]) == "SHELL" {
				ok = false
			}
			continue // NAME=VALUE
		}
		n := 5
		if line[0] == '@' {
			n = 1
		}
		rest := line
		for ; n > 0; n-- {
			rest = strings.TrimLeft(rest, " \t")
			k := strings.IndexAny(rest, " \t")
			if k < 0 {
				rest = ""
				break
			}
			rest = rest[k:]
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			continue
		}
		if k := strings.IndexByte(rest, '%'); k >= 0 && (k == 0 || rest[k-1] != '\\') {
			ok = false
			rest = rest[:k]
		}
		texts = append(texts, rest)
	}
	return texts, ok
}
