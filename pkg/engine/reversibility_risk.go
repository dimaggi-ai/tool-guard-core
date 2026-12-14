package engine

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// The reversibility risk of a call: what else, beyond its reversibility
// class, the engine can see that makes it risky. It is exposed as the field
// "reversibility_risk" so the irreversibility floor can escalate an
// unknown call only when it is also risky, instead of every call the
// classifier cannot place:
//
//	{and: [{field: reversibility, operator: eq, value: unknown},
//	       {field: reversibility_risk, operator: neq, value: none}]}
//
// The value is "none", or the risk kinds below joined by commas in sorted
// order ("delete,outside_workdir").
//
// Only a shell command surface (parameters.command, parameters.cmd,
// parameters.argv) is read for these kinds. A call with no shell command
// whose class is unknown has the kind unclassified_tool: its effect cannot
// be seen at all, so the floor keeps escalating it.
const (
	RiskWrite           = "write"             // creates or overwrites a file (cp, tee, touch, mkdir, dd of=)
	RiskRedirect        = "redirect"          // an output redirection to a file
	RiskDelete          = "delete"            // removes files or resources (rm, a remove/delete subcommand)
	RiskMove            = "move"              // moves or renames (mv, a move/rename subcommand)
	RiskTruncate        = "truncate"          // truncate(1)
	RiskEditInPlace     = "edit_in_place"     // sed -i and other in-place rewrites
	RiskPermissions     = "permissions"       // chmod, chown, chgrp
	RiskOutsideWorkdir  = "outside_workdir"   // a path outside the working directory
	RiskCredentialPath  = "credential_path"   // a named credential store
	RiskGuardPath       = "guard_path"        // the agent's or Tool Guard's own configuration
	RiskTransfer        = "transfer"          // a program that moves data over the network
	RiskStdinShell      = "stdin_shell"       // a shell that reads its commands from standard input
	RiskGitHistory      = "git_history"       // rewrites or discards git history or work
	RiskPublish         = "publish"           // pushes, publishes, deploys or releases
	RiskSQLWrite        = "sql_write"         // an SQL statement that changes data or schema
	RiskGuardFlagged    = "guard_flagged"     // the coding-agent shell guard asks or denies
	RiskOpaqueProgram   = "opaque_program"    // the program name is built from an expansion
	RiskUnclassifiedRun = "unclassified_tool" // an unknown call with no shell command
)

// RiskNone is the value of reversibility_risk when nothing is seen.
const RiskNone = "none"

// reversibilityRiskReasonKey holds, in the field map, what set the first
// risk kind. The NUL byte keeps it out of reach of a policy field name.
const reversibilityRiskReasonKey = "\x00reversibility_risk_reason"

// riskSet collects risk kinds with the first reason seen for any kind.
type riskSet struct {
	kinds map[string]bool
	why   string
}

func (r *riskSet) add(kind, why string) {
	if r.kinds == nil {
		r.kinds = map[string]bool{}
	}
	r.kinds[kind] = true
	if r.why == "" {
		r.why = why
	}
}

func (r *riskSet) value() string {
	if len(r.kinds) == 0 {
		return RiskNone
	}
	out := make([]string, 0, len(r.kinds))
	for k := range r.kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// ReversibilityRisk returns the reversibility_risk value of a call and the
// reason for its first kind. class is the call's reversibility class; cwd
// is the working directory the caller reported, or "" (then every absolute
// or home path counts as outside it).
func ReversibilityRisk(env domain.ActionEnvelope, class ReversibilityClass, cwd string) (string, string) {
	return reversibilityRisk(env, class, cwd, ClassifyGuardCommand)
}

// reversibilityRisk is ReversibilityRisk with the coding-agent guard
// supplied by the caller, so an evaluation that also runs the guard from a
// command_classify rule asks it once.
func reversibilityRisk(env domain.ActionEnvelope, class ReversibilityClass, cwd string, classifyGuard func(cmd, cwd string) (string, string)) (string, string) {
	params := parseParams(env.Parameters)
	var r riskSet
	shell := false
	if cmd := firstString(params, "command", "cmd"); cmd != "" {
		shell = true
		shellRisk(cmd, cwd, 0, &r)
		if v, why := classifyGuard(cmd, cwd); v != "allow" {
			r.add(RiskGuardFlagged, "the coding-agent shell guard says "+v+": "+why)
		}
	}
	if argv, ok := normalizeArgv(params["argv"]); ok && len(argv) > 0 {
		shell = true
		quoted := make([]string, len(argv))
		for i, a := range argv {
			quoted[i] = shellQuoteWord(a)
		}
		shellRisk(strings.Join(quoted, " "), cwd, 0, &r)
	}
	if firstString(params, "url") != "" {
		r.add(RiskTransfer, "the call sends an HTTP request")
	}
	if !shell && class == Unknown {
		r.add(RiskUnclassifiedRun, "the call runs no shell command, so the engine cannot see what it changes")
	}
	return r.value(), r.why
}

// shellQuoteWord single-quotes a word for the tokenizer.
func shellQuoteWord(w string) string {
	return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
}

// riskTransferProgs move data over the network.
var riskTransferProgs = map[string]bool{
	"curl": true, "wget": true, "scp": true, "sftp": true, "ftp": true, "lftp": true,
	"tftp": true, "rsync": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
	"telnet": true, "ssh": true, "rclone": true, "aws": true, "gsutil": true, "az": true,
	"s3cmd": true, "http": true, "https": true, "xh": true, "xhs": true, "aria2c": true,
	"smbclient": true, "mail": true, "sendmail": true, "mutt": true, "psql": true,
	"mysql": true, "mariadb": true, "mongo": true, "mongosh": true, "redis-cli": true,
	"sqlcmd": true, "clickhouse-client": true,
}

// riskVerbs are subcommand words of a program the classifier does not know
// that name what the call does: `docker rm`, `npm publish`,
// `kubectl delete`, `pip install`.
var riskVerbs = map[string]string{
	"rm": RiskDelete, "rmi": RiskDelete, "remove": RiskDelete, "delete": RiskDelete,
	"del": RiskDelete, "destroy": RiskDelete, "drop": RiskDelete, "purge": RiskDelete,
	"prune": RiskDelete, "kill": RiskDelete, "uninstall": RiskDelete, "erase": RiskDelete,
	"wipe": RiskDelete, "clean": RiskDelete, "clear": RiskDelete, "reset": RiskDelete,
	"terminate": RiskDelete, "down": RiskDelete, "stop": RiskDelete, "revoke": RiskDelete,
	"mv": RiskMove, "move": RiskMove, "rename": RiskMove,
	"truncate": RiskTruncate,
	"publish":  RiskPublish, "push": RiskPublish, "deploy": RiskPublish,
	"release": RiskPublish, "upload": RiskPublish, "send": RiskPublish,
	"apply": RiskWrite, "install": RiskWrite, "create": RiskWrite, "write": RiskWrite,
	"set": RiskWrite, "put": RiskWrite, "update": RiskWrite, "upgrade": RiskWrite,
	"edit": RiskWrite, "patch": RiskWrite, "replace": RiskWrite, "restore": RiskWrite,
	"import": RiskWrite, "add": RiskWrite, "merge": RiskWrite, "restart": RiskWrite,
	"start": RiskWrite, "enable": RiskWrite, "disable": RiskWrite, "scale": RiskWrite,
	"rollback": RiskWrite, "migrate": RiskWrite,
	// Power and session verbs (systemctl poweroff, a VM's halt): they stop
	// the machine or everything on it, like stop and kill above.
	"poweroff": RiskDelete, "reboot": RiskDelete, "halt": RiskDelete,
	"shutdown": RiskDelete, "kexec": RiskDelete, "suspend": RiskDelete,
	"hibernate": RiskDelete, "hybrid-sleep": RiskDelete, "suspend-then-hibernate": RiskDelete,
	"soft-reboot": RiskDelete,
	// A GitHub or GitLab subcommand that changes something people other than
	// the operator can see. "gh pr close 5" ran unreviewed before this.
	"close": RiskPublish, "reopen": RiskPublish, "comment": RiskPublish,
	"label": RiskPublish, "archive": RiskPublish,
}

// pkgInstallSubcommands are the install spellings of the package managers a
// coding agent runs most. Every one of them unpacks third-party code and runs
// that code's own install/build scripts, so they all carry the same risk as
// `pip install`. `npm ci` and `npm i` were the only install spellings with no
// risk at all: "ci" and "i" are not words the generic verb table knows, so
// `npm ci` fell through unreviewed while `npm install` was escalated.
var pkgInstallSubcommands = map[string]map[string]bool{
	"npm":  {"ci": true, "i": true, "install": true, "link": true},
	"npx":  {"install": true},
	"pnpm": {"ci": true, "i": true, "install": true, "link": true},
	"yarn": {"install": true, "add": true},
	"bun":  {"i": true, "install": true, "add": true},
}

// archiveExtractProg lists programs that unpack or pack files. An unpack
// creates or overwrites files it did not name one by one, and it can be told
// to write anywhere, so it carries a write risk. Listing (-l, -t, tf) does not.
var archiveExtractProg = map[string]bool{
	"tar": true, "bsdtar": true, "gtar": true, "cpio": true, "pax": true,
	"zip": true, "unzip": true, "7z": true, "7za": true, "7zr": true,
	"rar": true, "unrar": true, "ar": true, "dtrx": true, "unarchiver": true,
	"gunzip": true, "bunzip2": true, "xz": true, "zstd": true, "unzstd": true,
	"untar": true, "ungzip": true,
}

// archiveRisk reports whether an archive program is being asked to write.
func archiveRisk(prog string, args []string) (string, bool) {
	if !archiveExtractProg[prog] {
		return "", false
	}
	for _, a := range args {
		switch {
		case a == "-l" || a == "--list" || a == "-t" || a == "--test" || a == "-T":
			return "", false
		case strings.HasPrefix(a, "-"):
			// -x / --extract / --get unpack; -c on tar creates an archive,
			// which also writes a file.
			switch {
			case a == "-x" || a == "--extract" || a == "--get" || a == "-u" || a == "-c" || a == "--create":
				return RiskWrite, true
			}
			if strings.Contains(a, "x") && !strings.Contains(a, "t") {
				// tar -xzf, tar -zxvf, gzip -xd
				return RiskWrite, true
			}
			continue
		}
		// A bare operand of tar is a bundle of single-letter verbs.
		if prog == "tar" || prog == "bsdtar" || prog == "gtar" {
			if strings.HasPrefix(a, "@") || strings.ContainsAny(a, "xru") {
				return RiskWrite, true
			}
			if strings.Contains(a, "t") || strings.Contains(a, "c") {
				// tf lists; cf creates an archive, which writes one file.
				if strings.Contains(a, "c") {
					return RiskWrite, true
				}
				return "", false
			}
			continue
		}
		switch strings.ToLower(a) {
		case "l", "list", "t", "tf", "diff", "i", "info", "v":
			return "", false
		default:
			// For these programs an operand means the default action, which is
			// unpack (unzip a.zip) or pack (zip a.zip f) - both write.
			return RiskWrite, true
		}
	}
	// gunzip, xz and friends decompress by default: no operand verb means write.
	switch prog {
	case "gunzip", "bunzip2", "xz", "zstd", "unzstd", "unzip", "untar", "ungzip", "dtrx":
		return RiskWrite, true
	}
	return "", false
}

// riskSQLWriteRe finds an SQL statement that changes data or schema inside
// an argument (psql -c "DELETE FROM t").
var riskSQLWriteRe = lazyRegexp(`(?i)(^|[\s;(])(delete\s+from|drop\s+\w+|truncate\b|update\s+\S+\s+set\b|insert\s+into|alter\s+\w+|grant\s|revoke\s|create\s+\w+|merge\s+into)`)

// riskScriptRe finds, in program text given to an interpreter (python -c,
// node -e, a here-document), a call that writes, deletes, runs a program or
// opens a connection. Text that matches is risky; text that does not is not
// proven safe, it only shows nothing the engine can name.
var riskScriptWriteRe = lazyRegexp(`open\([^)]*['"][wax+]|\.write_(text|bytes)\(|writeFileSync|writeFile\(|>\s*['"]?/|\bfs\.(write|append)`)
var riskScriptDeleteRe = lazyRegexp(`\b(os\.remove|os\.unlink|os\.rmdir|shutil\.rmtree|unlink\(|rmSync|rmdirSync|unlinkSync|\.unlink\(|\.rmdir\()`)
var riskScriptMoveRe = lazyRegexp(`\b(os\.rename|os\.replace|shutil\.move|renameSync)\b`)
var riskScriptRunRe = lazyRegexp(`\b(subprocess|os\.system|os\.popen|child_process|execSync|spawnSync|system\()`)
var riskScriptNetRe = lazyRegexp(`\b(requests\.|urllib\.request|urlopen|http\.client|socket\.|fetch\(|axios|https?\.request)`)

// scriptRisk reads program text given to an interpreter.
func scriptRisk(text, cwd string, r *riskSet) {
	switch {
	case riskScriptDeleteRe.MatchString(text):
		r.add(RiskDelete, "the program text deletes files")
	case riskScriptMoveRe.MatchString(text):
		r.add(RiskMove, "the program text moves files")
	case riskScriptWriteRe.MatchString(text):
		r.add(RiskWrite, "the program text writes files")
	}
	if riskScriptRunRe.MatchString(text) {
		r.add(RiskWrite, "the program text runs other programs")
	}
	if riskScriptNetRe.MatchString(text) {
		r.add(RiskTransfer, "the program text opens a network connection")
	}
	for _, p := range scriptPathRe.FindAllString(text, -1) {
		pathRisk(p, p, false, cwd, r)
	}
}

var scriptPathRe = lazyRegexp(`(~|/)[A-Za-z0-9._@/-]*[A-Za-z0-9_]`)

// riskSafeSinks are files a redirection or an argument may name without
// writing or reading anything of the user's.
var riskSafeSinks = map[string]bool{
	"/dev/null": true, "/dev/stdout": true, "/dev/stderr": true, "/dev/tty": true,
	"/dev/zero": true, "/dev/stdin": true, "/dev/random": true, "/dev/urandom": true,
	"/dev/fd/0": true, "/dev/fd/1": true, "/dev/fd/2": true,
}

// credentialStoreParts are the named credential stores, as path parts. A
// path that holds one of them is a credential path.
var credentialStoreParts = []string{
	"/.ssh/", "/.aws/", "/.gnupg/", "/.config/gh/", "/.docker/config.json/",
	"/.netrc/", "/.npmrc/", "/.pypirc/", "/.git-credentials/", "/.config/gcloud/",
	"/.azure/", "/.kube/config/", "/.claude/.credentials.json/",
}

// guardConfigParts are the configuration of the agent and of Tool Guard.
var guardConfigParts = []string{
	"/.claude/", "/.codex/", "/.gemini/", "/tool-guard/", "/etc/tool-guard/",
	"/var/lib/tool-guard/", "/var/log/tool-guard/",
}

// pathRisk records the risk of one word that may be a path: a credential
// store, the guard's configuration, or a place outside cwd. unresolved
// words count only by their literal parts.
func pathRisk(value, raw string, unresolved bool, cwd string, r *riskSet) {
	v := value
	if unresolved {
		v = strings.Trim(raw, `"'`)
		for _, home := range []string{"${HOME}", "$HOME"} {
			if strings.HasPrefix(v, home) {
				v = "~" + v[len(home):]
			}
		}
	}
	if v == "" || riskSafeSinks[v] || strings.Contains(v, "://") {
		return
	}
	slashed := "/" + strings.Trim(v, "/") + "/"
	for _, part := range credentialStoreParts {
		if strings.Contains(slashed, part) {
			r.add(RiskCredentialPath, fmt.Sprintf("%q names a credential store", shortRaw(raw)))
			break
		}
	}
	for _, part := range guardConfigParts {
		if strings.Contains(slashed, part) {
			r.add(RiskGuardPath, fmt.Sprintf("%q names the agent's or Tool Guard's configuration", shortRaw(raw)))
			break
		}
	}
	switch {
	case strings.HasPrefix(v, "~"):
		home := cwdHome(cwd)
		if home == "" || !insideDir(path.Join(home, strings.TrimPrefix(v[1:], "/")), cwd) {
			r.add(RiskOutsideWorkdir, fmt.Sprintf("%q is outside the working directory", shortRaw(raw)))
		}
	case strings.HasPrefix(v, "/"):
		if !insideDir(path.Clean(v), cwd) && !inTempDir(path.Clean(v)) {
			r.add(RiskOutsideWorkdir, fmt.Sprintf("%q is outside the working directory", shortRaw(raw)))
		}
	case v == ".." || strings.HasPrefix(v, "../") || strings.Contains(v, "/../"):
		if cwd == "" || !insideDir(path.Join(cwd, v), cwd) {
			r.add(RiskOutsideWorkdir, fmt.Sprintf("%q climbs out of the working directory", shortRaw(raw)))
		}
	}
}

// inTempDir reports whether p is a temporary directory or below one. Like
// the shell guard (guardClassifyPath), the engine reads them as scratch
// space, not as a place outside the work.
func inTempDir(p string) bool {
	for _, tmp := range tempRoots() {
		if p == tmp || strings.HasPrefix(p, tmp+"/") {
			return true
		}
	}
	return false
}

// tempRoots are the scratch directories a session writes to without meaning
// to change anything: the fixed ones, plus whatever TMPDIR names. macOS and
// containers put TMPDIR somewhere else (on macOS /var/folders/.../T/, where
// `mktemp` writes), and a scratch file there is not an out-of-workspace write.
func tempRoots() []string {
	roots := []string{"/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"}
	if t := os.Getenv("TMPDIR"); t != "" && filepath.IsAbs(t) {
		roots = append(roots, filepath.Clean(t))
	}
	return roots
}

// cwdHome returns the home directory a cwd under /home/NAME or /Users/NAME
// belongs to, or "".
func cwdHome(cwd string) string {
	parts := strings.Split(strings.Trim(cwd, "/"), "/")
	if len(parts) >= 2 && (parts[0] == "home" || parts[0] == "Users") {
		return "/" + parts[0] + "/" + parts[1]
	}
	return ""
}

// insideDir reports whether the clean absolute path p is cwd or below it.
// With no cwd nothing is inside.
func insideDir(p, cwd string) bool {
	if cwd == "" || !path.IsAbs(cwd) {
		return false
	}
	c := path.Clean(cwd)
	return p == c || strings.HasPrefix(p, c+"/")
}

// shellRisk records the risk kinds of a shell command text.
func shellRisk(cmd, cwd string, depth int, r *riskSet) {
	if depth > maxShellSubstDepth {
		r.add(RiskOpaqueProgram, "the command nests deeper than the engine reads")
		return
	}
	outer, docs := cmd, []hereDoc(nil)
	if o, d, ok := splitHereDocs(cmd); ok {
		outer, docs = o, d
	}
	toks := tokenizeShell(outer)
	for _, t := range redirectTargets(toks) {
		if t.unresolved {
			r.add(RiskRedirect, fmt.Sprintf("the output redirection target %q is built from an expansion", shortRaw(t.raw)))
			continue
		}
		if riskSafeSinks[t.value] {
			continue
		}
		r.add(RiskRedirect, fmt.Sprintf("the output redirection writes %q", shortRaw(t.value)))
	}
	for _, t := range toks {
		if t.kind == tokWord {
			pathRisk(t.value, t.raw, t.unresolved, cwd, r)
			if v, ok := attachedOptionPath(t.value); ok && !t.unresolved {
				pathRisk(v, t.raw, false, cwd, r)
			}
		}
	}
	next := 0
	for _, seg := range splitShellSegments(toks) {
		var mine []hereDoc
		for _, t := range seg {
			if t.kind == tokRedirRead && (t.value == "<<" || t.value == "<<-") && next < len(docs) {
				mine = append(mine, docs[next])
				next++
			}
		}
		if name := programEnvAssignment(commandWords(seg)); name != "" {
			r.add(RiskWrite, fmt.Sprintf("the assignment %s= names a program or configuration the command runs with", name))
		}
		words, header := stripReservedWords(stripLeadingAssignments(commandWords(seg)))
		if header {
			continue
		}
		words = stripCommandPrefix(words)
		if len(words) == 0 {
			continue
		}
		segmentRisk(words, mine, cwd, depth, r)
	}
	for _, d := range docs[min(next, len(docs)):] {
		scriptRisk(d.text(), cwd, r)
	}
	for _, sub := range extractCommandSubsts(outer) {
		if strings.TrimSpace(sub) != "" {
			shellRisk(sub, cwd, depth+1, r)
		}
	}
}

// segmentRisk records the risk of one command (wrappers and reserved words
// already removed). docs are the here-documents it reads.
func segmentRisk(words []shellToken, docs []hereDoc, cwd string, depth int, r *riskSet) {
	if words[0].unresolved || words[0].value == "" {
		r.add(RiskOpaqueProgram, fmt.Sprintf("the program name %q is built from an expansion", shortRaw(words[0].raw)))
		return
	}
	prog := filepath.Base(words[0].value)
	vals := wordValues(words)
	args := vals[1:]
	shown := shortRaw(strings.Join(rawWords(words), " "))
	for _, a := range args {
		if riskSQLWriteRe.MatchString(a) {
			r.add(RiskSQLWrite, fmt.Sprintf("%q carries an SQL statement that changes data", shown))
			break
		}
	}
	switch {
	case prog == "rm" || prog == "rmdir" || prog == "unlink" || prog == "shred":
		r.add(RiskDelete, fmt.Sprintf("%q deletes files", shown))
	case prog == "mv":
		r.add(RiskMove, fmt.Sprintf("%q moves files", shown))
	case prog == "truncate":
		r.add(RiskTruncate, fmt.Sprintf("%q truncates files", shown))
	case prog == "chmod" || prog == "chown" || prog == "chgrp":
		r.add(RiskPermissions, fmt.Sprintf("%q changes permissions or ownership", shown))
	case prog == "sed" && isMutatingProg(prog, vals):
		r.add(RiskEditInPlace, fmt.Sprintf("%q rewrites files in place", shown))
	case prog == "sed" && !sedReadsOnly(args) && sedScriptMayWrite(args):
		r.add(RiskWrite, fmt.Sprintf("%q may write a file or run a command (w, W, e or an s flag w or e)", shown))
	case (prog == "awk" || prog == "gawk" || prog == "mawk" || prog == "nawk") && awkMayWrite(args):
		r.add(RiskWrite, fmt.Sprintf("%q may write a file or run a command (a redirection, a pipe or system())", shown))
	case (prog == "perl" || prog == "ruby") && perlEditsInPlace(args):
		r.add(RiskEditInPlace, fmt.Sprintf("%q rewrites files in place", shown))
	case prog == "gh" && ghAPIWrites(args):
		r.add(RiskPublish, fmt.Sprintf("%q sends a request that changes something on GitHub", shown))
	case prog == "rg" && rgRunsProgram(args), prog == "sort" && sortRunsProgram(args):
		r.add(RiskWrite, fmt.Sprintf("%q runs a program named in an option", shown))
	case prog == "journalctl" && journalctlChanges(args):
		r.add(RiskDelete, fmt.Sprintf("%q deletes, rotates or moves journal files", shown))
	case prog == "find":
		if findIsDestructive(args) {
			r.add(RiskDelete, fmt.Sprintf("%q deletes files or runs a program on them", shown))
		} else if findWritesFile(args) {
			r.add(RiskWrite, fmt.Sprintf("%q writes a file", shown))
		}
	case isMutatingProg(prog, vals):
		r.add(RiskWrite, fmt.Sprintf("%q writes files", shown))
	case riskTransferProgs[prog]:
		r.add(RiskTransfer, fmt.Sprintf("%q moves data over the network", shown))
	case prog == "git":
		gitRisk(args, shown, r)
	case isShellInterpreter(prog):
		c := parseShellCall(words[0].value, words[1:])
		if c.stdin || c.runsInput || !c.known {
			r.add(RiskStdinShell, fmt.Sprintf("%q runs commands it reads from standard input", shown))
		}
		for _, t := range c.commands {
			if t.unresolved {
				r.add(RiskOpaqueProgram, fmt.Sprintf("%q runs a command text built from an expansion", shown))
				continue
			}
			shellRisk(t.value, cwd, depth+1, r)
		}
		for _, d := range docs {
			if d.outer() {
				r.add(RiskOpaqueProgram, fmt.Sprintf("%q runs a here-document that holds an expansion of the outer shell", shown))
			}
			shellRisk(d.text(), cwd, depth+1, r)
		}
		return
	case prog == "eval":
		shellRisk(strings.Join(args, " "), cwd, depth+1, r)
		return
	case prog == "source" || prog == ".":
		r.add(RiskStdinShell, fmt.Sprintf("%q runs a file in the current shell", shown))
	case isPythonProg(prog) || prog == "node" || prog == "perl" || prog == "ruby" || prog == "php":
		for i, a := range args {
			if (a == "-c" || a == "-e" || a == "--eval" || a == "-E") && i+1 < len(args) {
				scriptRisk(args[i+1], cwd, r)
			}
		}
	default:
		// A program the classifier does not know: its subcommand words say
		// what it does (docker rm, npm publish, kubectl apply).
		if prog == "crontab" {
			// The program's whole job is to change what runs later without a
			// human in the loop, so there is no safe spelling to reason about:
			// `crontab file` and `crontab -` replace the user's schedule, and
			// `crontab -r` deletes it outright. `-l` is the read, and stays one.
			for _, a := range args {
				switch a {
				case "-l", "--list":
					return
				case "-r", "--unsubscribe":
					r.add(RiskDelete, "the program \"crontab\" with -r deletes the user's whole schedule")
					return
				}
			}
			r.add(RiskWrite, "the program \"crontab\" replaces what the user has scheduled to run later")
			return
		}
		if kind, ok := archiveRisk(prog, args); ok {
			r.add(kind, fmt.Sprintf("%q unpacks or packs files: it creates or overwrites files it does not name one by one", shown))
			return
		}
		if subs, ok := pkgInstallSubcommands[prog]; ok {
			for _, a := range args {
				if strings.HasPrefix(a, "-") {
					continue
				}
				if subs[strings.ToLower(a)] {
					r.add(RiskWrite, fmt.Sprintf("%q installs third-party packages, which runs those packages' own install scripts", shown))
					return
				}
				break
			}
		}
		seen := 0
		for _, a := range args {
			if strings.HasPrefix(a, "--") {
				// A long option named for what it does: rsync --delete,
				// a tool's --wipe or --purge.
				name, _, _ := strings.Cut(strings.ToLower(a[2:]), "=")
				if kind, ok := riskVerbs[name]; ok {
					r.add(kind, fmt.Sprintf("%q: the option %q names what the program does", shown, a))
					break
				}
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if kind, ok := riskVerbs[strings.ToLower(a)]; ok {
				r.add(kind, fmt.Sprintf("%q: %q names what the program does", shown, a))
				break
			}
			seen++
			if seen == 3 {
				break
			}
		}
	}
	for _, d := range docs {
		scriptRisk(d.text(), cwd, r)
	}
}

// gitRisk records the git subcommands that rewrite or discard history or
// work, or publish it.
func gitRisk(args []string, shown string, r *riskSet) {
	sub, rest, ok := splitGitArgs(args)
	if !ok {
		if len(args) > 0 {
			r.add(RiskGitHistory, fmt.Sprintf("%q changes how git runs (-c, --exec-path)", shown))
		}
		return
	}
	has := func(names ...string) bool {
		for _, a := range rest {
			for _, n := range names {
				if a == n || strings.HasPrefix(a, n+"=") {
					return true
				}
			}
		}
		return false
	}
	if has("--upload-pack", "--receive-pack", "--exec") ||
		(sub == "ls-remote" && gitLsRemoteRunsProgram(rest)) ||
		(sub == "grep" && !gitReadsOnly(args)) {
		r.add(RiskWrite, fmt.Sprintf("%q runs a program named in an option", shown))
	}
	switch sub {
	case "push":
		r.add(RiskPublish, fmt.Sprintf("%q publishes commits", shown))
	case "reset", "rebase", "filter-branch", "filter-repo", "update-ref", "gc", "prune",
		"replace", "clean", "restore", "rm", "mv", "am", "cherry-pick", "revert":
		r.add(RiskGitHistory, fmt.Sprintf("%q rewrites or discards history or work", shown))
	case "commit":
		if has("--amend", "--fixup", "--squash") {
			r.add(RiskGitHistory, fmt.Sprintf("%q rewrites the last commit", shown))
		}
	case "checkout", "switch":
		if has("--", "-f", "--force", "-B", "-C", ".", "--discard-changes") {
			r.add(RiskGitHistory, fmt.Sprintf("%q discards changes", shown))
		}
	case "branch":
		if has("-d", "-D", "--delete", "-m", "-M", "--move", "-f", "--force", "-c", "-C") {
			r.add(RiskGitHistory, fmt.Sprintf("%q deletes, moves or resets a branch", shown))
		}
	case "tag":
		if has("-d", "--delete", "-f", "--force") {
			r.add(RiskGitHistory, fmt.Sprintf("%q deletes or moves a tag", shown))
		}
	case "stash":
		if len(rest) > 0 && (rest[0] == "drop" || rest[0] == "clear") {
			r.add(RiskGitHistory, fmt.Sprintf("%q discards stashed work", shown))
		}
	case "reflog":
		if len(rest) > 0 && (rest[0] == "expire" || rest[0] == "delete") {
			r.add(RiskGitHistory, fmt.Sprintf("%q discards reflog entries", shown))
		}
	case "worktree":
		if len(rest) > 0 && (rest[0] == "remove" || rest[0] == "prune") {
			r.add(RiskGitHistory, fmt.Sprintf("%q removes a worktree", shown))
		}
	case "submodule":
		if len(rest) > 0 && rest[0] == "deinit" {
			r.add(RiskGitHistory, fmt.Sprintf("%q removes a submodule's working tree", shown))
		}
	case "notes":
		if len(rest) > 0 && (rest[0] == "remove" || rest[0] == "prune") {
			r.add(RiskGitHistory, fmt.Sprintf("%q removes notes", shown))
		}
	case "remote":
		r2 := rest
		for len(r2) > 0 && (r2[0] == "-v" || r2[0] == "--verbose") {
			r2 = r2[1:]
		}
		if len(r2) > 0 && (r2[0] == "remove" || r2[0] == "rm" || r2[0] == "prune") {
			r.add(RiskGitHistory, fmt.Sprintf("%q removes a remote or its tracking branches", shown))
		}
		// add and set-url write remote.NAME.url, the same write as `git
		// config remote.NAME.url`: a later push or fetch goes to the URL they
		// set. rename and set-branches set no URL: rename moves a remote's
		// settings and tracking branches to a new name and is undone by
		// renaming it back, and set-branches only chooses which branches a
		// fetch copies into the remote's own tracking branches.
		if len(r2) > 0 && (r2[0] == "add" || r2[0] == "set-url") {
			r.add(RiskWrite, fmt.Sprintf("%q sets the URL a later git push or fetch uses", shown))
		}
	case "config":
		if !gitReadsOnly(args) {
			r.add(RiskWrite, fmt.Sprintf("%q changes git configuration", shown))
		}
	}
}

// gitLsRemoteRunsProgram reports whether git ls-remote is given
// --upload-pack (or --exec), in any abbreviation git accepts (--up, --exe).
func gitLsRemoteRunsProgram(rest []string) bool {
	for _, a := range rest {
		if strings.HasPrefix(a, "--u") || strings.HasPrefix(a, "--exe") {
			return true
		}
	}
	return false
}

// attachedOptionPath returns the output path an option word carries glued to
// it: the value of --output=/path (any abbreviation, --outp=), --target...=,
// --dest...=, or of -o/path. The same path as a separate word (--output /path,
// -o /path) is already read as a path. Other options (--prefix=/usr) are
// left alone.
func attachedOptionPath(w string) (string, bool) {
	if strings.HasPrefix(w, "--") {
		name, v, ok := strings.Cut(w[2:], "=")
		if ok && (strings.HasPrefix(name, "o") || strings.HasPrefix(name, "target") || strings.HasPrefix(name, "dest")) &&
			(strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~")) {
			return v, true
		}
		return "", false
	}
	if strings.HasPrefix(w, "-o/") || strings.HasPrefix(w, "-o~") {
		return w[2:], true
	}
	return "", false
}

// sedScriptMayWrite reports whether an inline sed script holds a letter that
// can start a command or flag that writes a file or runs one: w, W, e. The
// script is the -e values, or the first operand when there is no -e and no
// -f (a script file is not read here, as a python script file is not).
// Expansions ($x, ${x}, $(...)) are left out, so "${start},${end}p" holds
// none.
func sedScriptMayWrite(args []string) bool {
	var scripts []string
	first := ""
	fromFile := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if first == "" && i+1 < len(args) {
				first = args[i+1]
			}
			i = len(args)
		case a == "-e" || a == "--expression":
			if i+1 < len(args) {
				scripts = append(scripts, args[i+1])
			}
			i++
		case strings.HasPrefix(a, "--expression="):
			scripts = append(scripts, strings.TrimPrefix(a, "--expression="))
		case a == "-l" || a == "--line-length":
			i++
		case a == "--file" || strings.HasPrefix(a, "--file="):
			fromFile = true
			if a == "--file" {
				i++
			}
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && a[0] == '-':
			j := strings.IndexAny(a, "efl")
			switch {
			case j < 0:
			case a[j] == 'e' && j+1 < len(a):
				scripts = append(scripts, a[j+1:])
			case a[j] == 'e' && i+1 < len(args):
				scripts = append(scripts, args[i+1])
				i++
			case a[j] == 'f':
				// The script is read from a file, as python reads one.
				fromFile = true
				if j+1 == len(a) {
					i++
				}
			case a[j] == 'l' && j+1 == len(a):
				i++
			}
		default:
			if first == "" {
				first = a
			}
		}
	}
	if len(scripts) == 0 && first != "" && !fromFile {
		scripts = append(scripts, first)
	}
	for _, sc := range scripts {
		if strings.ContainsAny(shellExpansionRe.ReplaceAllString(sc, ""), "wWe") {
			return true
		}
	}
	return false
}

var shellExpansionRe = lazyRegexp(`\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_][A-Za-z0-9_]*`)

// awkMayWrite reports whether an awk call that is not proven read-only has
// an inline program with a sign of a write or a run: system, a pipe, a ">",
// getline or an @-directive. A program read from a file (-f) is not seen,
// as a script run by python or node is not.
func awkMayWrite(args []string) bool {
	if awkReadsOnly(args) {
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f" || a == "--file" || a == "-F" || a == "-v" || a == "--field-separator" || a == "--assign":
			i++
			continue
		case strings.HasPrefix(a, "-") && a != "-e" && a != "--source":
			continue
		case a == "-e" || a == "--source":
			if i+1 >= len(args) {
				return false
			}
			i++
			a = args[i]
		}
		return strings.Contains(a, "system") || strings.ContainsAny(a, "|>@") || strings.Contains(a, "getline")
	}
	return false
}

// perlEditsInPlace reports whether a perl or ruby call has -i, alone, with a
// backup suffix (-i.bak) or in a cluster (-pi). The letters after which the
// rest of the word is a value (e, E, M, m, I, x, d, D, V, l, 0, C) end the
// scan.
func perlEditsInPlace(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' {
			// The program file or its arguments.
			return false
		}
		if a[1] == '-' {
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if c == 'i' {
				return true
			}
			if strings.IndexByte("eEMmIxdDVl0C", c) >= 0 {
				if (c == 'e' || c == 'E') && j == len(a)-1 {
					i++ // -e CODE
				}
				break
			}
		}
	}
	return false
}

// ghAPIWrites reports whether `gh api` sends a request that changes
// something: a method other than GET or HEAD, or fields or an input body
// (which make gh send POST) when the method is not given. A GraphQL query
// with no "mutation" in its fields only reads.
func ghAPIWrites(args []string) bool {
	if len(args) == 0 || args[0] != "api" {
		return false
	}
	method := ""
	fields := false
	graphql := false
	mutation := false
	for i := 1; i < len(args); i++ {
		a := args[i]
		value := func(short, long string) (string, bool) {
			switch {
			case a == short || a == long:
				if i+1 < len(args) {
					i++
					return args[i], true
				}
				return "", true
			case strings.HasPrefix(a, long+"="):
				return strings.TrimPrefix(a, long+"="), true
			case short != "" && strings.HasPrefix(a, short):
				return strings.TrimPrefix(a, short), true
			}
			return "", false
		}
		if v, ok := value("-X", "--method"); ok {
			method = strings.ToUpper(v)
			continue
		}
		for _, o := range [][2]string{{"-f", "--raw-field"}, {"-F", "--field"}, {"", "--input"}} {
			if v, ok := value(o[0], o[1]); ok {
				fields = true
				if strings.Contains(v, "mutation") || o[1] == "--input" {
					// The --input body is not seen here.
					mutation = true
				}
				break
			}
		}
		if a == "graphql" {
			graphql = true
		}
	}
	switch {
	case method != "":
		return method != "GET" && method != "HEAD"
	case graphql:
		return mutation
	}
	return fields
}
