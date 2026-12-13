package engine

import (
	"net/url"
	"path/filepath"
	"strings"
)

// A download client writes a file whose name it takes from the URL:
// `curl -O https://x/settings.json` and `wget https://x/settings.json`
// write settings.json in the working directory without a word of the
// command naming that path. downloadTouchesProtected reads those names.
//
// Every operand is read as a URL, with or without a scheme. A URL that is an
// expansion ($URL) gives no name and is not read. A server that picks the
// name (curl -J, wget --content-disposition) can write any file in the
// directory, so the directory must not hold a protected path or lie inside
// one. wget -x and wget -r -nH rebuild the path of the URL below the
// directory. An output directory the check cannot read ($D) is a hit.

// curlShortWithArg are the curl short options that take a value.
const curlShortWithArg = "oeHduXATFxmKbcwrCEYyzQDPUt"

// wgetShortWithArg are the wget short options that take a value. -n takes
// letters (-nd, -nH, -nc).
const wgetShortWithArg = "OoaePUtTwQiBDIXlARn"

// downloadLongValueOptions are long options of curl and wget whose value is
// the next word and is not a URL to download.
var downloadLongValueOptions = map[string]bool{
	"referer": true, "proxy": true, "preproxy": true, "header": true, "proxy-header": true,
	"output": true, "user-agent": true, "data": true, "user": true, "form": true,
	"data-raw": true, "data-binary": true, "data-urlencode": true, "data-ascii": true,
	"json": true, "doh-url": true, "socks4": true, "socks4a": true, "socks5": true,
	"socks5-hostname": true, "ipfs-gateway": true, "url-query": true, "cookie": true,
	"cookie-jar": true, "request": true, "max-time": true, "connect-timeout": true,
	"retry": true, "retry-delay": true, "retry-max-time": true, "config": true,
	"cacert": true, "capath": true, "cert": true, "key": true, "resolve": true,
	"connect-to": true, "interface": true, "write-out": true, "range": true,
	"limit-rate": true, "dump-header": true, "trace": true, "trace-ascii": true,
	"stderr": true, "upload-file": true, "oauth2-bearer": true, "variable": true,
	"base": true, "tries": true, "timeout": true, "wait": true, "level": true,
	"accept": true, "reject": true, "domains": true, "exclude-domains": true,
	"include-directories": true, "exclude-directories": true, "output-file": true,
	"append-output": true, "input-file": true, "post-data": true, "post-file": true,
	"body-data": true, "method": true, "http-user": true, "http-password": true,
	"quota": true, "execute": true, "load-cookies": true, "save-cookies": true,
	"ca-certificate": true, "certificate": true, "private-key": true, "bind-address": true,
	"restrict-file-names": true, "default-page": true,
}

// wgetFlagOptions are wget long options that take no value although curl
// has a long option of that name that takes one (wget --proxy is on/off).
var wgetFlagOptions = map[string]bool{"proxy": true, "cookie": true, "no-proxy": true, "no-cookies": true, "cookies": true}

// wgetLongNames are the wget long options readDownloadCall reads by name.
// wget accepts an unambiguous prefix of a long option (--content-disp).
// wget also has a --no-X form of each boolean option X (--no-force-d is
// --no-force-directories); the --no-X form takes no value. Each name here
// is a real wget 1.25 option, so a prefix that is unambiguous to wget is
// unambiguous in this list too.
var wgetLongNames = []string{
	"output-document", "directory-prefix", "content-disposition", "trust-server-names",
	"no-directories", "no-host-directories", "force-directories", "directories",
	"host-directories", "recursive", "mirror",
	"no-force-directories", "no-content-disposition", "no-trust-server-names",
	"restrict-file-names",
	"page-requisites", "spider", "no-spider", "cut-dirs", "execute", "input-file",
	"default-page", "config", "base", "no-clobber", "no-check-certificate", "quiet",
	"verbose", "no-verbose", "continue", "timestamping", "level", "tries", "timeout",
	"user-agent", "header", "post-data", "post-file", "output-file", "append-output",
	"load-cookies", "save-cookies", "accept", "reject", "domains", "wait", "limit-rate",
	"http-user", "http-password", "method", "body-data", "quota", "user", "password",
	"no-parent", "convert-links", "adjust-extension", "server-response", "show-progress",
	"span-hosts",
}

// wgetOff reports whether a wget boolean value turns the setting off
// (off, 0, no, false, in any letter case).
func wgetOff(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "0", "no", "false":
		return true
	}
	return false
}

// wgetLongName returns the wget long option that name abbreviates, or name.
func wgetLongName(name string) string {
	found := ""
	for _, n := range wgetLongNames {
		if n == name {
			return n
		}
		if strings.HasPrefix(n, name) {
			if found != "" {
				return name
			}
			found = n
		}
	}
	if found != "" {
		return found
	}
	return name
}

// curlURLGlobRe matches a curl URL glob: {a,b} or [1-9].
var curlURLGlobRe = lazyRegexp(`\{[^{}]*\}|\[[^\[\]]*\]`)

// curlOutputCaptureRe matches a glob capture in a curl -o name (#1).
var curlOutputCaptureRe = lazyRegexp(`#[0-9]+`)

// downloadCall is what downloadTouchesProtected reads from a curl or wget
// call.
type downloadCall struct {
	urls, dirs, outs  []shellToken
	remote, explicit  bool // curl -O; wget -O
	serverName, glob  bool // curl -J, wget --content-disposition; curl globs
	hostDirs, noHost  bool // wget -x, -r; -nH
	noDirs, recursive bool // wget -nd; wget -r, -m, -p
	spider, next      bool // wget --spider; curl -: (several transfers)
	// hidden: the URLs or names come from a file the check does not read
	// (wget -i, wget -e, curl -K, curl --url @FILE), so any name in the
	// directory can be written.
	hidden      bool
	defaultPage string // wget --default-page
	// trust: wget --trust-server-names, which names the file after the
	// path of the last redirect, so with -x -nH the server picks the whole
	// path below the directory.
	trust bool
	// fileCase is wget --restrict-file-names=lowercase ('l') or
	// uppercase ('u'), which changes the letter case of the names it
	// writes; 0 keeps it.
	fileCase byte
	// remoteURLs are the curl URLs saved under their remote name (see
	// curlOutputs).
	remoteURLs []shellToken
	// expandWrites are the files a curl --expand-X option writes whose
	// name holds a {{variable}} the check cannot read.
	expandWrites []shellToken
	// files are the files an option names that the program writes (curl
	// --dump-header, wget -o, wget -e save_cookies=FILE), each read under
	// the working directory.
	files []shellToken
	// noClobber is wget -nc or curl --no-clobber; rewrite is wget -N, -c
	// or -m, which write into a file that is there (see linkWrites).
	noClobber, rewrite bool
	// spanHosts is wget -H, which with -r follows links to other hosts
	// and writes each below its own host directory.
	spanHosts bool
}

// wgetModelledKeys are the wget -e (wgetrc) commands readDownloadCall
// reads; wgetQuietKeys are those that change no name of a file wget
// writes. Any other command can (input, base, cut_dirs, warc_file), so it
// leaves the names hidden.
var wgetModelledKeys = map[string]bool{
	"dirprefix": true, "contentdisposition": true, "trustservernames": true,
	"restrictfilenames": true, "recursive": true, "mirror": true, "pagerequisites": true,
	"dirstruct": true, "addhostdir": true, "spider": true, "outputdocument": true,
	"savecookies": true, "spanhosts": true,
}

var wgetQuietKeys = map[string]bool{
	"robots": true, "tries": true, "timeout": true, "readtimeout": true, "connecttimeout": true,
	"dnstimeout": true, "wait": true, "waitretry": true, "randomwait": true, "quiet": true,
	"verbose": true, "useragent": true, "header": true, "checkcertificate": true,
	"cacertificate": true, "cadirectory": true, "limitrate": true, "httpuser": true,
	"httppassword": true, "user": true, "password": true, "netrc": true, "cookies": true,
	"loadcookies": true, "passiveftp": true, "httpproxy": true, "httpsproxy": true,
	"ftpproxy": true, "noproxy": true, "useproxy": true, "retryconnrefused": true,
	"continue": true, "noclobber": true, "timestamping": true, "serverresponse": true,
	"showprogress": true, "progress": true, "dotstyle": true, "inet4only": true,
	"inet6only": true, "preferfamily": true, "localencoding": true, "remoteencoding": true,
	"iri": true, "compression": true, "maxredirect": true, "secureprotocol": true,
	"httpsonly": true, "debug": true, "dnscache": true, "ignorelength": true, "level": true,
	"accept": true, "reject": true, "domains": true, "excludedomains": true,
	"noparent": true, "spanhosts": true, "followftp": true, "relativeonly": true,
	"keepsessioncookies": true, "method": true, "bodydata": true, "postdata": true,
	"postfile": true, "authnochallenge": true, "httpkeepalive": true, "cache": true,
}

// curlFileOptions are the curl options whose value names a file curl
// writes (or, for output-dir, a directory it writes in).
var curlFileOptions = map[string]bool{
	"output": true, "output-dir": true, "dump-header": true, "trace": true, "trace-ascii": true,
	"stderr": true, "cookie-jar": true, "hsts": true, "alt-svc": true, "etag-save": true,
	"libcurl": true, "ssl-sessions": true, "write-out": true,
}

// curlOutputs pairs curl URLs with outputs the way curl 8 does. Each URL
// and each -O, -o, --out-null or --no-remote-name fills the first entry
// ("node") of the transfer that lacks one of its kind, or adds an entry:
// `curl -O --no-remote-name U` saves U under its remote name (the
// --no-remote-name finds no free entry and does nothing), and
// `curl U1 -O U2` saves U1, not U2. --remote-name-all makes each entry
// added after it save under the remote name, and --no-remote-name then
// turns off one entry only: `curl --remote-name-all --no-remote-name U1 U2`
// saves U2. Every -: starts a transfer with no entries and no
// --remote-name-all.
type curlOutputs struct {
	nodes     []curlNode
	remoteAll bool
	remote    []shellToken
}

type curlNode struct {
	remote, out, hasURL bool
	url                 shellToken
}

// output fills the first entry without an output; with none, it adds
// one, unless add is false and --remote-name-all is off.
func (o *curlOutputs) output(remote, add bool) {
	for k := range o.nodes {
		if !o.nodes[k].out {
			o.nodes[k].remote, o.nodes[k].out = remote, true
			return
		}
	}
	if !add && !o.remoteAll {
		return
	}
	o.nodes = append(o.nodes, curlNode{remote: remote, out: true})
}

// addURL fills the first entry without a URL, or adds one.
func (o *curlOutputs) addURL(u shellToken) {
	for k := range o.nodes {
		if !o.nodes[k].hasURL {
			o.nodes[k].hasURL, o.nodes[k].url = true, u
			return
		}
	}
	o.nodes = append(o.nodes, curlNode{remote: o.remoteAll, hasURL: true, url: u})
}

// endTransfer records the URLs of this transfer saved under the remote
// name and starts the next transfer.
func (o *curlOutputs) endTransfer() {
	for _, n := range o.nodes {
		if n.hasURL && n.remote {
			o.remote = append(o.remote, n.url)
		}
	}
	o.nodes, o.remoteAll = nil, false
}

// wgetFileCase reads a wget --restrict-file-names value, a comma list
// (unix,lowercase): lowercase and uppercase set the case of the names, a
// later one winning; the other modes keep it.
func wgetFileCase(v string, prev byte) byte {
	for _, m := range strings.Split(v, ",") {
		switch strings.ToLower(strings.TrimSpace(m)) {
		case "lowercase":
			prev = 'l'
		case "uppercase":
			prev = 'u'
		}
	}
	return prev
}

// asciiCase changes the ASCII letters of s to lower ('l') or upper ('u')
// case, as wget --restrict-file-names does; other bytes are kept.
func asciiCase(s string, mode byte) string {
	if mode == 0 {
		return s
	}
	b := []byte(s)
	for k, ch := range b {
		switch {
		case mode == 'l' && ch >= 'A' && ch <= 'Z':
			b[k] = ch + 'a' - 'A'
		case mode == 'u' && ch >= 'a' && ch <= 'z':
			b[k] = ch - 'a' + 'A'
		}
	}
	return string(b)
}

// readDownloadCall reads the words after curl or wget.
func readDownloadCall(prog string, args []shellToken) downloadCall {
	c := downloadCall{glob: true}
	globoff := false
	var outs curlOutputs
	// wget --content-disposition and --trust-server-names, each with its
	// --no- form.
	var wgetCD, wgetTrust bool
	addURL := func(u shellToken) {
		c.urls = append(c.urls, u)
		outs.addURL(u)
	}
	// $'...' words are decoded: curl -O $'https://x/settings.json'.
	args = append([]shellToken(nil), args...)
	for k := range args {
		if args[k].unresolved {
			if v, ok := ansiCWordValue(args[k].raw); ok {
				args[k].value, args[k].unresolved, args[k].marked = v, false, v
			}
		}
	}
	// wgetExecute reads a wget -e command (dir_prefix=..., content_disposition=on).
	wgetExecute := func(val shellToken) {
		key, setting, _ := strings.Cut(val.value, "=")
		key = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(strings.TrimSpace(key)))
		if val.unresolved || !wgetModelledKeys[key] && !wgetQuietKeys[key] {
			c.hidden = true
		}
		file := func() {
			f := val
			f.value, f.marked = strings.TrimSpace(setting), strings.TrimSpace(setting)
			c.files = append(c.files, f)
		}
		switch key {
		case "outputdocument":
			c.explicit = true
			file()
		case "savecookies":
			file()
		case "dirprefix":
			d := val
			d.value, d.marked = strings.TrimSpace(setting), strings.TrimSpace(setting)
			c.dirs = append(c.dirs, d)
		case "contentdisposition":
			wgetCD = !wgetOff(setting)
		case "trustservernames":
			wgetTrust = !wgetOff(setting)
		case "restrictfilenames":
			c.fileCase = wgetFileCase(setting, c.fileCase)
		case "recursive", "mirror", "pagerequisites":
			c.recursive = true
			if key == "mirror" {
				c.rewrite = true
			}
		case "timestamping", "continue":
			c.rewrite = c.rewrite || !wgetOff(setting)
		case "noclobber":
			c.noClobber = !wgetOff(setting)
		case "spanhosts":
			c.spanHosts = !wgetOff(setting)
		case "dirstruct":
			if wgetOff(setting) {
				c.hostDirs, c.noDirs = false, true
			} else {
				c.hostDirs, c.noDirs = true, false
			}
		case "addhostdir":
			// add_hostdir=off is -nH; any other value keeps the host
			// directory, which is the default.
			if wgetOff(setting) {
				c.noHost = true
			}
		case "spider":
			// spider=off undoes an earlier --spider.
			if wgetOff(setting) {
				c.spider = false
			}
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		switch {
		case a.unresolved && !strings.HasPrefix(v, "-"):
			addURL(a)
		case v == "--":
			for _, u := range args[i+1:] {
				addURL(u)
			}
			i = len(args)
		case strings.HasPrefix(v, "--"):
			name, val, hasVal := strings.Cut(v[2:], "=")
			if prog == "wget" {
				name = wgetLongName(name)
			}
			// curl 8 --expand-X is --X with each {{name}} in the value
			// replaced by a --variable, which can come from the
			// environment or a file (--variable %HOME, --variable n@FILE):
			// a value with {{ is one the check cannot read.
			expand := false
			if prog == "curl" && strings.HasPrefix(name, "expand-") {
				name, expand = name[len("expand-"):], true
			}
			next := func() shellToken {
				var t shellToken
				if hasVal {
					t = shellToken{kind: tokWord, value: val, raw: a.raw, marked: val, unresolved: a.unresolved}
				} else if i+1 < len(args) {
					i++
					t = args[i]
				}
				if expand && strings.Contains(t.value, "{{") {
					t.unresolved = true
					if curlFileOptions[name] {
						c.expandWrites = append(c.expandWrites, t)
					}
				}
				return t
			}
			switch {
			case prog == "curl" && name == "remote-name":
				outs.output(true, true)
			case prog == "curl" && name == "no-remote-name":
				outs.output(false, false)
			case prog == "curl" && name == "remote-name-all":
				outs.remoteAll = true
			case prog == "curl" && name == "no-remote-name-all":
				outs.remoteAll = false
			case prog == "curl" && name == "out-null":
				outs.output(false, true)
			case prog == "curl" && name == "config":
				c.hidden = true
				next()
			case prog == "curl" && name == "remote-header-name":
				c.serverName = true
			case prog == "curl" && name == "no-clobber":
				c.noClobber = true
			case prog == "curl" && name == "globoff":
				globoff = true
			case prog == "curl" && name == "no-globoff":
				globoff = false
			case prog == "curl" && name == "next":
				c.next = true
				outs.endTransfer()
			case prog == "curl" && name == "output-dir":
				c.dirs = append(c.dirs, next())
			case prog == "curl" && name == "output":
				c.outs = append(c.outs, next())
				outs.output(false, true)
			case prog == "curl" && name == "url":
				// curl 8.13 reads the URLs of --url @FILE from FILE, and
				// saves each under its remote name.
				u := next()
				if u.unresolved && expand || strings.HasPrefix(u.value, "@") {
					c.hidden = true
				}
				addURL(u)
			case prog == "curl" && curlFileOptions[name]:
				if f := next(); name != "write-out" {
					c.files = append(c.files, f)
				}
			case prog == "wget" && name == "output-document":
				c.explicit = true
				c.files = append(c.files, next())
			case prog == "wget" && (name == "output-file" || name == "append-output" || name == "save-cookies"):
				c.files = append(c.files, next())
			case prog == "wget" && name == "directory-prefix":
				c.dirs = append(c.dirs, next())
			case prog == "wget" && name == "content-disposition":
				wgetCD = !(hasVal && wgetOff(val))
			case prog == "wget" && name == "trust-server-names":
				wgetTrust = !(hasVal && wgetOff(val))
			case prog == "wget" && name == "no-content-disposition":
				wgetCD = false
			case prog == "wget" && name == "no-trust-server-names":
				wgetTrust = false
			case prog == "wget" && name == "restrict-file-names":
				// The value is optional and only follows an "=": in
				// `--restrict-file-names lowercase` wget 1.25 reads none.
				if hasVal {
					c.fileCase = wgetFileCase(val, c.fileCase)
				}
			case prog == "wget" && (name == "no-directories" || name == "no-force-directories"):
				// --no-force-directories is -nd, as --no-directories is.
				c.hostDirs, c.noDirs = false, true
			case prog == "wget" && name == "no-host-directories":
				c.noHost = true
			case prog == "wget" && (name == "force-directories" || name == "directories"):
				// -x, --directories and -nd set the same wget setting: the
				// later wins. A boolean takes a value: --directories=off
				// is -nd.
				if hasVal && wgetOff(val) {
					c.hostDirs, c.noDirs = false, true
				} else {
					c.hostDirs, c.noDirs = true, false
				}
			case prog == "wget" && name == "host-directories":
				// --host-directories=off is -nH.
				c.noHost = hasVal && wgetOff(val)
			case prog == "wget" && (name == "recursive" || name == "mirror" || name == "page-requisites"):
				c.recursive = true
				c.rewrite = c.rewrite || name == "mirror"
			case prog == "wget" && (name == "timestamping" || name == "continue"):
				c.rewrite = c.rewrite || !(hasVal && wgetOff(val))
			case prog == "wget" && name == "no-clobber":
				c.noClobber = !(hasVal && wgetOff(val))
			case prog == "wget" && name == "span-hosts":
				c.spanHosts = !(hasVal && wgetOff(val))
			case prog == "wget" && name == "spider":
				// --spider=off downloads.
				c.spider = !(hasVal && wgetOff(val))
			case prog == "wget" && name == "no-spider":
				c.spider = false
			case prog == "wget" && name == "cut-dirs":
				next()
			case prog == "wget" && name == "execute":
				wgetExecute(next())
			case prog == "wget" && (name == "input-file" || name == "config"):
				c.hidden = true
				next()
			case prog == "wget" && name == "default-page":
				c.defaultPage = next().value
			case prog == "wget" && wgetFlagOptions[name]:
			case downloadLongValueOptions[name] && !hasVal:
				i++
			}
		case v == "-:" && prog == "curl":
			c.next = true
			outs.endTransfer()
		case strings.HasPrefix(v, "-") && len(v) > 1:
			withArg := curlShortWithArg
			if prog == "wget" {
				withArg = wgetShortWithArg
			}
			i = shortCluster(args, i, withArg, func(letter byte, val shellToken) {
				switch prog {
				case "curl":
					switch letter {
					case 'O':
						outs.output(true, true)
					case 'J':
						c.serverName = true
					case 'g':
						globoff = true
					case 'o':
						c.outs = append(c.outs, val)
						outs.output(false, true)
					case 'D', 'c':
						c.files = append(c.files, val)
					case 'K':
						c.hidden = true
					}
				case "wget":
					switch letter {
					case 'e':
						wgetExecute(val)
					case 'i':
						c.hidden = true
					case 'O':
						c.explicit = true
						c.files = append(c.files, val)
					case 'o', 'a':
						c.files = append(c.files, val)
					case 'P':
						c.dirs = append(c.dirs, val)
					case 'x':
						// -x and -nd set the same wget setting: the later wins.
						c.hostDirs, c.noDirs = true, false
					case 'r', 'm', 'p':
						c.recursive = true
						c.rewrite = c.rewrite || letter == 'm'
					case 'N', 'c':
						c.rewrite = true
					case 'H':
						c.spanHosts = true
					case 'n':
						// -nd, -nH, -nc, -ndH: wget reads each letter.
						c.noDirs = c.noDirs || strings.Contains(val.value, "d")
						c.noHost = c.noHost || strings.Contains(val.value, "H")
						c.noClobber = c.noClobber || strings.Contains(val.value, "c")
					}
				}
			})
		default:
			addURL(a)
		}
	}
	// With several transfers (-:) a -g of one does not hold for the others.
	c.glob = !globoff || c.next
	outs.endTransfer()
	c.remoteURLs = outs.remote
	c.remote = len(c.remoteURLs) > 0
	if prog == "wget" {
		c.serverName, c.trust = wgetCD || wgetTrust, wgetTrust
	}
	return c
}

// downloadTouchesProtected reports a file that curl or wget writes, with a
// name taken from the URL, that is a protected path or lies inside one.
// base is the working directory ("" is the directory of this process).
func downloadTouchesProtected(prog string, args []shellToken, base string, prefixes []string, env downloadEnv) (bool, string) {
	args, bad, ok := downloadConfigArgs(prog, args, base, env)
	if !ok {
		if bad.raw == "" {
			return true, "a configuration file of " + prog
		}
		return true, shortRaw(bad.raw)
	}
	c := readDownloadCall(prog, args)
	if len(c.expandWrites) > 0 {
		return true, shortRaw(c.expandWrites[0].raw)
	}
	for _, f := range c.files {
		if f.unresolved || f.value == "" || f.value == "-" {
			continue
		}
		if hit, target := matchLiteralPath(atBase(f, base), prefixes); hit {
			return true, target
		}
	}
	if c.spider {
		return false, ""
	}
	// Each transfer writes in its own output directory, or in the working
	// directory when it has none: every name is read in every directory.
	dirs := c.dirs
	if len(dirs) == 0 || c.next {
		dirs = append(dirs, dotWord)
	}
	writes := prog == "wget" && !c.explicit || prog == "curl" && (c.remote || len(c.outs) > 0) || c.hidden
	lw := c.linkWrites(prog)
	for _, d := range dirs {
		if !writes {
			break
		}
		if d.unresolved {
			return true, shortRaw(d.raw)
		}
		dir := atBase(d, base)
		if c.hidden || c.serverName && (prog == "wget" || c.remote) || prog == "wget" && c.recursive && (c.noDirs || c.noHost) {
			if hit, target := dirHoldsProtected(dir, prefixes); hit {
				return true, target
			}
			// A name the program picks can be the name of a link in dir.
			if hit, target := linkInDirToProtected(dir, 0, prefixes, lw, nil); hit {
				return true, target
			}
		}
		if prog == "wget" && (c.recursive || c.trust && c.hostDirs) && c.noHost && !c.noDirs {
			// The links of the site, and with -x -nH --trust-server-names
			// the path of a redirect, can name any path below dir. Without
			// -nH the path is below a host directory (127.0.0.1:8080/).
			if hit, target := treeDirTouchesProtected(plainWord(dir), "", prefixes); hit {
				return true, target
			}
		}
		if prog == "wget" && (c.recursive || c.trust && c.hostDirs) && !c.noDirs {
			// The site or the redirect picks a path below dir, which can
			// pass through a link to a directory there.
			tree := lw
			tree.dirs = true
			if hit, target := linkInDirToProtected(dir, maxLinkDepth, prefixes, tree, c.wgetHostDirs()); hit {
				return true, target
			}
		}
		for _, o := range c.outs {
			// curl -o '#1.json' names the file after a part of the URL,
			// which can hold a "/" or start with one.
			if o.unresolved || o.value == "" || o.value == "-" {
				continue
			}
			if !curlOutputCaptureRe.MatchString(o.value) {
				// curl -o NAME is read under the output directory.
				if hit, target := matchLiteralPath(atBase(o, dir), prefixes); hit {
					return true, target
				}
				continue
			}
			for _, name := range curlCaptureNames(o.value, c.urls, c.hidden) {
				form := atBase(plainWord(name), dir)
				if strings.ContainsAny(name, "*?") {
					if hit, target := globTouchesProtected(form, false, prefixes); hit {
						return true, target
					}
					continue
				}
				if hit, target := matchLiteralPath(form, prefixes); hit {
					return true, target
				}
			}
		}
		urls := c.urls
		if prog == "curl" {
			urls = c.remoteURLs
		}
		for _, u := range urls {
			if u.unresolved {
				continue
			}
			names, deep := downloadNames(prog, u.value, c)
			if deep {
				return true, netOverReason
			}
			for _, name := range names {
				form := atBase(plainWord(name), dir)
				if prog == "wget" && c.serverName && strings.Contains(name, "/") {
					// wget -x --content-disposition keeps the directories
					// of the URL and takes the file name from the server:
					// -x -nH .../conf/dl can write conf/settings.json.
					if hit, target := dirHoldsProtected(filepath.Dir(form), prefixes); hit {
						return true, target
					}
					if hit, target := linkInDirToProtected(filepath.Dir(form), 0, prefixes, lw, nil); hit {
						return true, target
					}
				}
				if strings.ContainsAny(name, "*?") {
					if hit, target := globTouchesProtected(form, false, prefixes); hit {
						return true, target
					}
					continue
				}
				if hit, target := matchLiteralPath(form, prefixes); hit {
					return true, target
				}
			}
		}
	}
	return false, ""
}

// dirHoldsProtected reports whether dir is a protected path, lies inside
// one, or holds one directly, so a file with any name in it can be one.
func dirHoldsProtected(dir string, prefixes []string) (bool, string) {
	if hit, target := matchLiteralPath(dir, prefixes); hit {
		return true, target
	}
	// ~/.claude, a relative ".", and a link to the directory name it.
	dirs := literalPathCandidates(dir)
	for _, p := range prefixes {
		for _, pc := range canonicalCandidates(expandUserPath(p)) {
			parent := filepath.Dir(pc)
			for _, d := range dirs {
				if d == parent || ignoresCase(p) && strings.EqualFold(d, parent) {
					return true, p
				}
			}
		}
	}
	return false, ""
}

// curlCaptureNames returns the names a curl -o value with captures (#1)
// can take: each #N is replaced by each item of the N-th {a,b} list of a
// URL, or by * for a [x-y] range or an unknown list. With a URL the check
// does not read (an expansion, or hidden: curl --url @FILE) a capture can
// be anything, so each #N is also *.
func curlCaptureNames(out string, urls []shellToken, hidden bool) []string {
	var names []string
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	wild := hidden
	for _, u := range urls {
		wild = wild || u.unresolved
	}
	if wild || len(urls) == 0 {
		add(curlOutputCaptureRe.ReplaceAllString(out, "*"))
	}
	for _, u := range urls {
		if u.unresolved {
			continue
		}
		groups := curlURLGlobRe.FindAllString(u.value, -1)
		forms := []string{out}
		for _, m := range curlOutputCaptureRe.FindAllString(out, -1) {
			n := 0
			for _, ch := range m[1:] {
				n = n*10 + int(ch-'0')
			}
			alts := []string{"*"}
			if n >= 1 && n <= len(groups) && groups[n-1][0] == '{' {
				alts = strings.Split(groups[n-1][1:len(groups[n-1])-1], ",")
			}
			var next []string
			for _, f := range forms {
				for _, a := range alts {
					if len(next) >= 64 {
						break
					}
					next = append(next, strings.Replace(f, m, a, 1))
				}
			}
			forms = next
		}
		for _, f := range forms {
			add(f)
		}
	}
	return names
}

// downloadNames returns the paths, relative to the output directory, that
// a download of u can write: the last part of its path (wget: decoded,
// and index.html for a path that ends in "/"), with and without the query;
// with wget -x or -r -nH also the whole path and each of its tails
// (--cut-dirs). A curl URL glob is expanded first; a range in it becomes
// a pattern. deep reports a wget -x -nH or -r -nH path with more than
// maxDownloadTails parts, whose tails are not listed: the caller denies
// it.
func downloadNames(prog, u string, c downloadCall) (names []string, deep bool) {
	urls := []string{u}
	if prog == "curl" && c.glob {
		urls = expandCurlGlob(u, 64)
	}
	for _, x := range urls {
		host, path, query := splitDownloadURL(x)
		var paths []string
		paths = append(paths, path)
		if prog == "wget" {
			if d, err := url.PathUnescape(path); err == nil && d != path {
				paths = append(paths, d)
			}
		}
		for _, p := range paths {
			parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
			last := parts[len(parts)-1]
			add := func(n string) {
				n = strings.NewReplacer(globOneMark, "?", globAnyMark, "*").Replace(n)
				if n == "" && prog == "wget" {
					n = "index.html"
					if c.defaultPage != "" {
						n = c.defaultPage
					}
				}
				// wget --restrict-file-names=lowercase writes .ENV as .env.
				n = asciiCase(n, c.fileCase)
				if n != "" && n != "." && n != ".." {
					names = append(names, n)
				}
			}
			add(last)
			if prog == "curl" {
				add(curlRemoteName(p))
			}
			if query != "" {
				add(last + "?" + query)
			}
			if prog == "wget" && (c.hostDirs || c.recursive) && !c.noDirs {
				whole := strings.TrimPrefix(p, "/")
				if strings.HasSuffix(whole, "/") || whole == "" {
					if c.defaultPage != "" {
						whole += c.defaultPage
					} else {
						whole += "index.html"
					}
				}
				if c.noHost {
					// Each tail is resolved against the file system (a
					// link below the output directory can lead to a
					// protected path), so the cost grows with the square
					// of the parts: a path with more parts than
					// maxDownloadTails is not listed, and the caller
					// denies it as too large to check.
					tail := strings.Split(whole, "/")
					if len(tail) > maxDownloadTails {
						deep = true
						continue
					}
					for k := range tail {
						add(strings.Join(tail[k:], "/"))
					}
				} else if host != "" {
					add(host + "/" + whole)
				}
			}
		}
	}
	return names, deep
}

// curlRemoteName returns the name curl 8 -O gives the file of a URL path:
// the path with its dot segments resolved ("." and "..", also written
// %2e), then without its trailing "/" and "\" characters, from the last
// "/" or "\" on: .../.env/ and .../a\.env\ and .../.env/x/.. all write
// .env (curl 8.23; curl 7 refused a name that ends in "/"). An empty name
// is curl_response.
func curlRemoteName(p string) string {
	var segs []string
	parts := strings.Split(p, "/")
	for k, s := range parts {
		switch strings.ToLower(s) {
		case ".", "%2e":
			if k == len(parts)-1 {
				segs = append(segs, "")
			}
		case "..", ".%2e", "%2e.", "%2e%2e":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
			if k == len(parts)-1 {
				segs = append(segs, "")
			}
		default:
			segs = append(segs, s)
		}
	}
	n := strings.TrimRight(strings.Join(segs, "/"), `/\`)
	if k := strings.LastIndexAny(n, `/\`); k >= 0 {
		n = n[k+1:]
	}
	if n == "" {
		return "curl_response"
	}
	return n
}

// maxDownloadTails bounds the parts of a wget -x -nH or -r -nH path whose
// tails downloadNames lists one by one.
const maxDownloadTails = 64

// splitDownloadURL returns the host, the path and the query of a URL, with
// or without a scheme. The host ends at the first "/", "?" or "#".
func splitDownloadURL(u string) (host, path, query string) {
	if k := strings.Index(u, "://"); k >= 0 {
		u = u[k+3:]
	}
	if k := strings.IndexByte(u, '#'); k >= 0 {
		u = u[:k]
	}
	end := strings.IndexAny(u, "/?")
	if end < 0 {
		return u, "/", ""
	}
	host, rest := u[:end], u[end:]
	path, query, _ = strings.Cut(rest, "?")
	if path == "" {
		path = "/"
	}
	return host, path, query
}

// globOneMark and globAnyMark stand for a glob ? and * in an expanded curl
// URL until it is split, where a ? would start the query.
const globOneMark, globAnyMark = "\x00", "\x01"

// expandCurlGlob expands the {a,b} lists of a curl URL into separate URLs
// and turns each [x-y] range into a pattern (? for one letter or digit,
// * otherwise), up to max URLs. Past max the rest of each list is left as
// a pattern.
func expandCurlGlob(u string, max int) []string {
	out := []string{u}
	for {
		changed := false
		var next []string
		for _, x := range out {
			loc := curlURLGlobRe.FindStringIndex(x)
			if loc == nil {
				next = append(next, x)
				continue
			}
			changed = true
			g := x[loc[0]:loc[1]]
			if g[0] == '[' {
				r := globAnyMark
				if lo, hi, ok := strings.Cut(g[1:len(g)-1], "-"); ok && len(lo) == 1 && len(strings.SplitN(hi, ":", 2)[0]) == 1 {
					r = globOneMark
				}
				next = append(next, x[:loc[0]]+r+x[loc[1]:])
				continue
			}
			alts := strings.Split(g[1:len(g)-1], ",")
			if len(next)+len(alts) > max {
				next = append(next, x[:loc[0]]+globAnyMark+x[loc[1]:])
				continue
			}
			for _, a := range alts {
				next = append(next, x[:loc[0]]+a+x[loc[1]:])
			}
		}
		out = next
		if !changed {
			return out
		}
	}
}
