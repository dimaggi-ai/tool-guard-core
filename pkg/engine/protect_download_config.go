package engine

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// curl and wget also take options from config files, and an option there
// acts as it does on the command line: an rc file with
// `output-dir = ~/.claude` makes `curl -K rc -O https://x/settings.json`
// write ~/.claude/settings.json. The files are:
//   - curl: $CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc, $HOME/.curlrc and
//     the .curlrc of the user's home directory, unless the first word is
//     -q (--disable); then each -K FILE (--config FILE) at its place among
//     the words, and a config line can name another config file.
//   - wget: $SYSTEM_WGETRC or /etc/wgetrc; then --config FILE, or else
//     $WGETRC, or else ~/.wgetrc; none with --no-config. Each line
//     `key = value` is the command `-e key=value`, read before the words
//     of the command.
//
// downloadConfigArgs puts the options of these files among the words, so
// that readDownloadCall reads them as it reads the command line. It reads
// each file as it is when the check runs. A file it cannot read, one the
// command text names again (and so can create or change before the program
// reads it: `printf 'output-dir=/x' > rc; curl -K rc ...`), standard
// input, or a variable that names one and that the text sets in a way the
// check cannot read, is returned as bad: the program can then write any
// file. A file another command wrote before this one is read as it is now.

// maxDownloadConfigDepth is how deep config files that name config files
// are read.
const maxDownloadConfigDepth = 4

// maxDownloadConfigSize is the largest config file read; a larger one is
// bad.
const maxDownloadConfigSize = 1 << 20

// accountHomeDir returns the home directory of the user account, which
// curl and wget read when $HOME holds no config file. Tests replace it.
var accountHomeDir = func() string {
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}
	return ""
}

// downloadEnv is the command text around a curl or wget call: its words
// can set the variables that name config files, and can create the files.
type downloadEnv struct {
	toks  []shellToken
	words []shellToken
}

// setsByName reports whether a command of the text can set or clear the
// variable name when it is written as a word of its own: the shared
// judgment of assignTokensPlain (a shell builtin or keyword given the name,
// eval, source, a function, a word that is not read), plus env, whose -u
// clears a name for the program it runs, and any "{" outside quotes, which
// can expand to more words or define a function.
func (e downloadEnv) setsByName(name string) bool {
	for _, t := range e.words {
		if unquotedBrace(t.raw) || filepath.Base(t.value) == "env" {
			return true
		}
	}
	return !assignTokensPlain(e.toks, map[string]assignValue{name: {}}, 0)
}

// downloadEnvOf returns the downloadEnv of the words of a command text.
func downloadEnvOf(toks []shellToken) downloadEnv {
	e := downloadEnv{toks: toks}
	for _, t := range toks {
		if t.kind == tokWord {
			e.words = append(e.words, t)
		}
	}
	return e
}

// variable returns the value the program sees for the environment variable
// name: the value of an assignment in the command text (NAME=v, export
// NAME=v, env NAME=v), or else the value in this process. dyn is true when
// the text sets or clears it in a way the check cannot read: an assignment
// with an expansion, two assignments with different values, an append
// (NAME+=v), or a word that is the name alone given to a command that can
// set or clear a name by it (export NAME, unset NAME, read NAME, env -u
// NAME; see setsByName). The name alone given to a program that does not
// (printenv HOME, echo HOME) sets nothing.
func (e downloadEnv) variable(name string) (val string, set, dyn bool) {
	var vals []string
	for _, t := range e.words {
		v := t.value
		if strings.HasPrefix(v, name+"+=") || (v == name && e.setsByName(name)) {
			return "", false, true
		}
		if !strings.HasPrefix(v, name+"=") {
			continue
		}
		if t.unresolved {
			return "", false, true
		}
		vals = append(vals, expandUserPath(v[len(name)+1:]))
	}
	if len(vals) == 0 {
		val, set = os.LookupEnv(name)
		return val, set, false
	}
	for _, v := range vals[1:] {
		if v != vals[0] {
			return "", false, true
		}
	}
	return vals[0], true, false
}

// names counts the words of the text that hold a path whose last element
// is base: a redirect target, an operand, a part of a shell -c text.
func (e downloadEnv) names(base string) int {
	n := 0
	for _, t := range e.words {
		for _, f := range strings.FieldsFunc(t.value, func(r rune) bool {
			return strings.ContainsRune(" \t\n\"'`;&|<>()=", r)
		}) {
			if filepath.Base(f) == base {
				n++
			}
		}
	}
	return n
}

// downloadConfigArgs returns args with the options of the config files
// prog reads put in their place. ok is false when a config source cannot
// be read; bad is then the word that names it.
func downloadConfigArgs(prog string, args []shellToken, base string, env downloadEnv) (out []shellToken, bad shellToken, ok bool) {
	if prog == "wget" {
		return wgetConfigArgs(args, base, env)
	}
	out = []shellToken{}
	if len(args) == 0 || args[0].unresolved || args[0].value != "-q" && args[0].value != "--disable" {
		files, bad, ok := curlImplicitConfigs(env)
		if !ok {
			return nil, bad, false
		}
		for _, f := range files {
			opts, bad, ok := readCurlConfig(plainWord(f), base, env, 0, 0)
			if !ok {
				return nil, bad, false
			}
			out = append(out, opts...)
		}
	}
	rest, bad, ok := curlConfigWords(args, base, env, 0)
	if !ok {
		return nil, bad, false
	}
	return append(out, rest...), shellToken{}, true
}

// curlImplicitConfigs returns the default config files of curl that exist.
// curl reads the first it finds; every one is returned.
func curlImplicitConfigs(env downloadEnv) ([]string, shellToken, bool) {
	var files []string
	for _, c := range []struct{ name, file string }{
		{"CURL_HOME", ".curlrc"}, {"XDG_CONFIG_HOME", "curlrc"}, {"XDG_CONFIG_HOME", ".curlrc"}, {"HOME", ".curlrc"},
	} {
		dir, set, dyn := env.variable(c.name)
		if dyn {
			return nil, plainWord("$" + c.name), false
		}
		if set && dir != "" {
			files = append(files, filepath.Join(dir, c.file))
		}
	}
	if h := accountHomeDir(); h != "" {
		files = append(files, filepath.Join(h, ".curlrc"))
	}
	return existingConfigs(files, env, 1)
}

// existingConfigs returns the files that exist, once each. A file the
// text names more than named times, which the text can create, is bad.
func existingConfigs(files []string, env downloadEnv, named int) ([]string, shellToken, bool) {
	var out []string
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] {
			continue
		}
		seen[f] = true
		if env.names(filepath.Base(f)) >= named {
			return nil, plainWord(f), false
		}
		if onRemoteMount(f) {
			return nil, plainWord(f), false
		}
		if _, err := sysStat(f); err == nil {
			out = append(out, f)
		}
	}
	return out, shellToken{}, true
}

// curlConfigWords returns the words of a curl command, or of a curl config
// file, with each -K FILE (--config FILE) replaced by the options of FILE.
func curlConfigWords(args []shellToken, base string, env downloadEnv, depth int) ([]shellToken, shellToken, bool) {
	var out []shellToken
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		var file shellToken
		switch {
		case a.unresolved && !strings.HasPrefix(v, "-"), v == "-:":
			out = append(out, a)
			continue
		case v == "--":
			return append(out, args[i:]...), shellToken{}, true
		case strings.HasPrefix(v, "--"):
			name, val, hasVal := strings.Cut(v[2:], "=")
			expand := strings.HasPrefix(name, "expand-")
			name = strings.TrimPrefix(name, "expand-")
			if name != "config" {
				out = append(out, a)
				if !hasVal && (downloadLongValueOptions[name] || curlFileOptions[name] || name == "url") && i+1 < len(args) {
					i++
					out = append(out, args[i])
				}
				continue
			}
			switch {
			case hasVal:
				file = shellToken{kind: tokWord, value: val, raw: a.raw, marked: val, unresolved: a.unresolved}
			case i+1 < len(args):
				i++
				file = args[i]
			default:
				continue
			}
			if expand && strings.Contains(file.value, "{{") {
				return nil, file, false
			}
		case strings.HasPrefix(v, "-") && len(v) > 1:
			k := 1
			for k < len(v) && !strings.ContainsRune(curlShortWithArg, rune(v[k])) {
				k++
			}
			if k == len(v) || v[k] != 'K' {
				out = append(out, a)
				if k == len(v)-1 && i+1 < len(args) {
					i++
					out = append(out, args[i])
				}
				continue
			}
			if k > 1 {
				out = append(out, shellToken{kind: tokWord, value: v[:k], raw: a.raw, marked: v[:k], unresolved: a.unresolved})
			}
			switch {
			case k+1 < len(v):
				file = shellToken{kind: tokWord, value: v[k+1:], raw: a.raw, marked: v[k+1:], unresolved: a.unresolved}
			case i+1 < len(args):
				i++
				file = args[i]
			default:
				continue
			}
		default:
			out = append(out, a)
			continue
		}
		if unplaced(file, base) {
			out = append(out, plainWord("-K"), file)
			continue
		}
		opts, bad, ok := readCurlConfig(file, base, env, 1, depth)
		if !ok {
			return nil, bad, false
		}
		out = append(out, opts...)
	}
	return out, shellToken{}, true
}

// unplaced reports a config word that names a relative path in the pass
// of the check that does not know the working directory (base ""): the
// file cannot be found there, and the passes that know the directory read
// it. The word is then kept as an option, which leaves the names hidden.
func unplaced(file shellToken, base string) bool {
	return base == "" && !file.unresolved && file.value != "" && file.value != "-" && !filepath.IsAbs(expandUserPath(file.value))
}

// configPath returns the file a config word names, or ok false for a word
// the check cannot read or standard input.
func configPath(file shellToken, base string) (string, bool) {
	if file.unresolved || file.value == "" || file.value == "-" {
		return "", false
	}
	p := expandUserPath(file.value)
	if !filepath.IsAbs(p) {
		p = atBase(plainWord(p), base)
	}
	if strings.HasPrefix(p, "/dev/") || strings.HasPrefix(p, "/proc/") {
		return "", false
	}
	return p, true
}

// readConfigFile reads a config file the text names: named is how many
// words name it where it is given (1 for an option value, 0 for a default
// file), so that one more word naming it is a word that can create it.
func readConfigFile(file shellToken, base string, env downloadEnv, named int) (string, string, bool) {
	p, ok := configPath(file, base)
	if !ok || env.names(filepath.Base(p)) > named || onRemoteMount(p) {
		return "", "", false
	}
	st, err := sysStat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxDownloadConfigSize {
		return "", "", false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", "", false
	}
	return p, string(b), true
}

// readCurlConfig returns the options of a curl config file as command
// words.
func readCurlConfig(file shellToken, base string, env downloadEnv, named, depth int) ([]shellToken, shellToken, bool) {
	if depth >= maxDownloadConfigDepth {
		return nil, file, false
	}
	p, text, ok := readConfigFile(file, base, env, named)
	if !ok {
		return nil, file, false
	}
	return curlConfigWords(parseCurlConfig(text, p), base, env, depth+1)
}

// parseCurlConfig reads a curl config file: one option a line, the name
// with or without its dashes, then blanks, "=" or ":", then the value,
// which is a word or a double-quoted string with backslash escapes; "#"
// starts a comment line. A long option and its value become one word
// --name=value.
func parseCurlConfig(text, path string) []shellToken {
	var out []shellToken
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimLeft(strings.TrimRight(line, "\r"), " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		j := strings.IndexAny(line, " \t=:")
		if j < 0 {
			j = len(line)
		}
		opt, rest := line[:j], strings.TrimLeft(line[j:], " \t=:")
		val := ""
		if strings.HasPrefix(rest, "\"") {
			var b strings.Builder
			for k := 1; k < len(rest) && rest[k] != '"'; k++ {
				ch := rest[k]
				if ch == '\\' && k+1 < len(rest) {
					k++
					ch = rest[k]
					switch ch {
					case 't':
						ch = '\t'
					case 'n':
						ch = '\n'
					case 'r':
						ch = '\r'
					case 'v':
						ch = '\v'
					}
				}
				b.WriteByte(ch)
			}
			val = b.String()
		} else if f := strings.Fields(rest); len(f) > 0 {
			val = f[0]
		}
		raw := path + ": " + strings.TrimSpace(line)
		word := func(v string) shellToken { return shellToken{kind: tokWord, value: v, raw: raw, marked: v} }
		switch {
		case !strings.HasPrefix(opt, "-"):
			opt = "--" + opt
			fallthrough
		case strings.HasPrefix(opt, "--"):
			if val != "" {
				opt += "=" + val
			}
			out = append(out, word(opt))
		default:
			out = append(out, word(opt))
			if val != "" && strings.ContainsRune(curlShortWithArg, rune(opt[len(opt)-1])) {
				out = append(out, word(val))
			}
		}
	}
	return out
}

// wgetConfigArgs returns the words of a wget command with the commands of
// its startup files before them, and without --config FILE.
func wgetConfigArgs(args []shellToken, base string, env downloadEnv) ([]shellToken, shellToken, bool) {
	var rest []shellToken
	var configs []shellToken
	noConfig := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		switch {
		case a.unresolved && !strings.HasPrefix(v, "-"):
		case v == "--":
			rest = append(rest, args[i:]...)
			i = len(args)
			continue
		case strings.HasPrefix(v, "--"):
			name, val, hasVal := strings.Cut(v[2:], "=")
			if name == "no-config" {
				noConfig = true
				continue
			}
			name = wgetLongName(name)
			if name == "config" {
				switch {
				case hasVal:
					configs = append(configs, shellToken{kind: tokWord, value: val, raw: a.raw, marked: val, unresolved: a.unresolved})
				case i+1 < len(args):
					i++
					configs = append(configs, args[i])
				}
				continue
			}
			if !hasVal && downloadLongValueOptions[name] && !wgetFlagOptions[name] && i+1 < len(args) {
				rest = append(rest, a)
				i++
				a = args[i]
			}
		case strings.HasPrefix(v, "-") && len(v) > 1:
			k := 1
			for k < len(v) && !strings.ContainsRune(wgetShortWithArg, rune(v[k])) {
				k++
			}
			if k == len(v)-1 && i+1 < len(args) {
				rest = append(rest, a)
				i++
				a = args[i]
			}
		}
		rest = append(rest, a)
	}
	if noConfig {
		return rest, shellToken{}, true
	}
	var out []shellToken
	add := func(file shellToken, named int) bool {
		p, text, ok := readConfigFile(file, base, env, named)
		if ok {
			out = append(out, parseWgetConfig(text, p)...)
		}
		return ok
	}
	// The system file.
	sys, set, dyn := env.variable("SYSTEM_WGETRC")
	switch {
	case dyn:
		return nil, plainWord("$SYSTEM_WGETRC"), false
	case set:
		if !add(plainWord(sys), 1) {
			return nil, plainWord(sys), false
		}
	default:
		files, bad, ok := existingConfigs([]string{"/etc/wgetrc"}, env, 1)
		if !ok {
			return nil, bad, false
		}
		for _, f := range files {
			if !add(plainWord(f), 0) {
				return nil, plainWord(f), false
			}
		}
	}
	// The user file: --config, or $WGETRC, or ~/.wgetrc.
	if len(configs) > 0 {
		for _, f := range configs {
			if unplaced(f, base) {
				out = append(out, plainWord("--config"), f)
				continue
			}
			if !add(f, 1) {
				return nil, f, false
			}
		}
		return append(out, rest...), shellToken{}, true
	}
	rc, set, dyn := env.variable("WGETRC")
	switch {
	case dyn:
		return nil, plainWord("$WGETRC"), false
	case set && rc != "" && unplaced(plainWord(rc), base):
		return append(append(out, plainWord("--config"), plainWord(rc)), rest...), shellToken{}, true
	case set && rc != "":
		if !add(plainWord(rc), 1) {
			return nil, plainWord(rc), false
		}
		return append(out, rest...), shellToken{}, true
	}
	var homes []string
	home, set, dyn := env.variable("HOME")
	if dyn {
		return nil, plainWord("$HOME"), false
	}
	if set && home != "" {
		homes = append(homes, filepath.Join(home, ".wgetrc"))
	}
	if h := accountHomeDir(); h != "" {
		homes = append(homes, filepath.Join(h, ".wgetrc"))
	}
	files, bad, ok := existingConfigs(homes, env, 1)
	if !ok {
		return nil, bad, false
	}
	for _, f := range files {
		if !add(plainWord(f), 0) {
			return nil, plainWord(f), false
		}
	}
	return append(out, rest...), shellToken{}, true
}

// parseWgetConfig reads a wgetrc file: `key = value` a line, "#" starts a
// comment line. Each line becomes the word --execute=key=value. wget keeps
// quotes in a value.
func parseWgetConfig(text, path string) []shellToken {
	var out []shellToken
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v := "--execute=" + strings.TrimSpace(key) + "=" + strings.TrimSpace(val)
		out = append(out, shellToken{kind: tokWord, value: v, raw: path + ": " + line, marked: v})
	}
	return out
}
