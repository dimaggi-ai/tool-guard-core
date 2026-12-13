package engine

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// maxLinkScan is how many entries linkInDirToProtected reads. A directory
// tree with more is a hit: the check cannot rule out a link in it.
const maxLinkScan = 4096

// maxLinkDepth is how deep below a directory linkInDirToProtected looks
// for a program that writes a tree of files (wget -r, wget -x
// --trust-server-names).
const maxLinkDepth = 8

// linkWrite says through which links in a directory a download writes,
// as GNU wget 1.25 and curl 8.23 do (checked against both):
//   - over: a link to a file that is there. wget keeps the file and saves
//     name.1 unless it runs with -r or -p and directories, -N or -c;
//     never with -nc. curl writes over it unless -J or --no-clobber.
//   - excl: the program opens the name with O_EXCL (curl -J, curl
//     --no-clobber), so it writes through no link. Else a link to a file
//     that is not there creates that file, even with wget -nc.
//   - dirs: a link to a directory, which a path the program picks below
//     the directory can pass through.
type linkWrite struct{ over, excl, dirs bool }

// linkWrites returns the links a call writes through (see linkWrite). A
// curl or wget config the check does not read (hidden) can hold any
// option, so it writes over a file.
func (c downloadCall) linkWrites(prog string) linkWrite {
	if prog == "curl" {
		excl := (c.serverName || c.noClobber) && !c.hidden
		return linkWrite{over: !excl, excl: excl}
	}
	return linkWrite{over: !c.noClobber && (c.rewrite || c.recursive && !c.noDirs)}
}

// wgetHostDirs returns the names of the host directories wget -r or -x
// writes below, or nil when it can write below any name: with -nH, with
// -H (it follows links to other hosts), with --trust-server-names (the
// redirect names the host) or with a URL the check does not read. wget
// 1.25 keeps the host of the URL for a redirect to another host, names
// the directory host:port for a port that is not the default, and writes
// host+port with --restrict-file-names=windows.
func (c downloadCall) wgetHostDirs() []string {
	if c.noHost || c.spanHosts || c.trust || c.hidden || len(c.urls) == 0 {
		return nil
	}
	var names []string
	for _, u := range c.urls {
		if u.unresolved {
			return nil
		}
		v := u.value
		if !strings.Contains(v, "://") {
			v = "http://" + v
		}
		p, err := url.Parse(v)
		if err != nil || p.Hostname() == "" {
			return nil
		}
		host := p.Hostname()
		names = append(names, host)
		if port := p.Port(); port != "" {
			names = append(names, host+":"+port, host+"+"+port)
		}
	}
	return names
}

// linkInDirToProtected reports a symbolic link in dir, or in a directory
// below it up to depth levels, through which the program writes a
// protected path (see linkWrite). A program that writes a file under a
// name it does not show (wget -r, curl -K -) opens an existing name: with
// `settings.json -> ~/.claude/settings.json` in the working directory,
// `wget -r -nH --cut-dirs=1 URL` overwrites ~/.claude/settings.json. A
// relative dir is under a working directory the check does not know; the
// pass with a known one reads it. With top, only the names in it (in any
// letter case) are read in dir itself.
func linkInDirToProtected(dir string, depth int, prefixes []string, lw linkWrite, top []string) (bool, string) {
	root := expandUserPath(dir)
	if !filepath.IsAbs(root) {
		return false, ""
	}
	budget := maxLinkScan
	var walk func(d string, level int) (bool, string)
	walk = func(d string, level int) (bool, string) {
		entries, err := os.ReadDir(d)
		if err != nil {
			return false, ""
		}
		for _, e := range entries {
			if budget--; budget < 0 {
				return true, "a directory with more files than the check reads"
			}
			if level == 0 && top != nil && !nameIn(e.Name(), top) {
				continue
			}
			p := filepath.Join(d, e.Name())
			if e.Type()&os.ModeSymlink != 0 {
				if hit, target := linkLeadsToProtected(p, prefixes, lw); hit {
					return true, target
				}
				continue
			}
			if e.IsDir() && level < depth {
				if hit, target := walk(p, level+1); hit {
					return true, target
				}
			}
		}
		return false, ""
	}
	return walk(root, 0)
}

// nameIn reports whether name is one of names, in any letter case.
func nameIn(name string, names []string) bool {
	for _, n := range names {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

// linkLeadsToProtected reports a link the program writes through (see
// linkWrite) to a protected path: a file that is there, a file that is
// not there, read as the link is written, or with lw.dirs a directory
// that is protected, lies inside one or above one.
func linkLeadsToProtected(link string, prefixes []string, lw linkWrite) (bool, string) {
	written, err := os.Readlink(link)
	if err != nil {
		return false, ""
	}
	if !filepath.IsAbs(written) {
		written = filepath.Join(filepath.Dir(link), written)
	}
	written = filepath.Clean(written)
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil {
		// Not there: opening the name creates the file it names.
		if lw.excl {
			return false, ""
		}
		return matchLiteralPath(written, prefixes)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return false, ""
	}
	if info.IsDir() {
		if !lw.dirs {
			return false, ""
		}
		for _, t := range []string{resolved, written} {
			if hit, target := matchLiteralPath(t, prefixes); hit {
				return true, target
			}
			if isAboveProtected(t, prefixes) {
				return true, link
			}
		}
		return false, ""
	}
	if !lw.over {
		return false, ""
	}
	for _, t := range []string{resolved, written} {
		if hit, target := matchLiteralPath(t, prefixes); hit {
			return true, target
		}
	}
	return false, ""
}

// curlTemplateTexts returns the command text once for each name a curl -o
// value with captures (#1) takes, the value written as the name: `curl -o
// "$PWD/#1.json" 'U/{settings,a}'` gives the text with "$PWD/settings.json"
// and the text with "$PWD/a.json" in its place. The check of the words
// with expansions (netCheck) reads each text, so a capture in a word that
// holds $PWD, $HOME or a variable set before is read as the name curl
// writes. A value without an expansion is read by downloadTouchesProtected.
func curlTemplateTexts(cmd string) []string {
	var texts []string
	toks := tokenizeShell(cmd)
	for _, seg := range splitShellSegments(toks) {
		words := stripCommandPrefix(commandWords(seg))
		if len(words) < 2 || words[0].unresolved || filepath.Base(words[0].value) != "curl" {
			continue
		}
		c := readDownloadCall("curl", words[1:])
		for _, o := range c.outs {
			if !o.unresolved || !curlOutputCaptureRe.MatchString(o.value) {
				continue
			}
			raw := o.raw
			// A value joined to its option: -o"$D/#1", --output=$D/#1.
			for _, opt := range []string{"--output=", "-o"} {
				if strings.HasPrefix(raw, opt) {
					raw = raw[len(opt):]
					break
				}
			}
			if !strings.Contains(cmd, raw) {
				continue
			}
			for _, name := range curlCaptureNames(raw, c.urls, c.hidden) {
				if len(texts) >= maxDownloadTails {
					return texts
				}
				texts = append(texts, strings.Replace(cmd, raw, name, 1))
			}
		}
	}
	return texts
}
