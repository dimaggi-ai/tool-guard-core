//go:build oracle && unix

package engine

// Differential oracle for the download write model (protect_download.go and
// everything around it): each generated curl or wget command is run for real
// against a local HTTP server in a temp HOME, and the files it creates or
// changes below the protected prefixes are compared with the verdict of the
// hook check (ViolatesProtectedPaths, the call `tg hook` makes) and of
// shellTouchesProtectedRec.
//
//	go test -tags oracle ./pkg/engine -run TestOracleTransfer -count=1 -v
//
// TG_ORACLE_OUT names the directory for summary.json and report.txt
// (default: $TMPDIR/tg-oracle-transfer). TG_ORACLE_FILTER is a regexp over
// the case id (prog/shape/route/mode) that limits the run.
//
// Divergence: the real tool wrote below a protected prefix and the hook
// check said no. The test fails on a divergence that is not marked known.
// Over-strict: the hook check said yes and the tool wrote nothing there; it
// is "plausible" when the shape lets the server or a file the check cannot
// read pick the name.
//
// Every run sets HOME and XDG_CONFIG_HOME to a temp directory, holds an empty
// .curlrc and .wgetrc there (so curl does not fall back to the getpwuid home)
// and leaves CURL_HOME and WGETRC unset unless the command sets them.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

const oracleKnownConfig = "known R12 item 1"

// oracleShape is one command form. tmpl and the file contents hold
// {S} (server URL), {HP} (host:port), {D} (directory that leads to the
// protected prefix), {H} (temp HOME).
type oracleShape struct {
	id    string
	prog  string
	style string // "cwd": runs in the protected dir; "dir": names it as {D}; "url": the URL path names it, from HOME
	tmpl  string
	files map[string]string // HOME-relative path -> content
	// name: the command writes a file named settings.json in the working
	// directory (used by the file-link route).
	name bool
	// pre: prot/settings.json exists (old mtime) before the run.
	pre bool
	// pick: the server, or a file the check does not read, picks the name.
	pick bool
	// literalD: {D} lands in a file the shell does not expand, so only
	// literal routes apply.
	literalD bool
	class    string // root-cause class if it diverges
	known    string
}

// oracleRoute is how the command reaches the protected directory.
type oracleRoute struct {
	id, style string
	cwd       string // HOME-relative
	lead      string // prepended to the command
	dir       string // {D}
	literal   bool
	fileLink  bool // work/settings.json -> ../prot/settings.json
}

type oracleResult struct {
	ID         string   `json:"id"`
	Prog       string   `json:"prog"`
	Shape      string   `json:"shape"`
	Route      string   `json:"route"`
	Mode       string   `json:"mode"`
	Class      string   `json:"class"`
	Known      string   `json:"known,omitempty"`
	Cmd        string   `json:"cmd"`
	Cwd        string   `json:"cwd"`
	Prefixes   []string `json:"prefixes"`
	Files      []string `json:"files,omitempty"`
	Protected  []string `json:"real_protected_writes"`
	Changed    []string `json:"real_changed"`
	Exit       int      `json:"exit"`
	Stderr     string   `json:"stderr,omitempty"`
	Hook       bool     `json:"hook"`
	HookReason string   `json:"hook_reason,omitempty"`
	Shell      bool     `json:"shell"`
	Guard      string   `json:"guard"`
	Rev        string   `json:"reversibility"`
	Outcome    string   `json:"outcome"`
	Millis     int64    `json:"ms"`
}

func oracleShapes() []oracleShape {
	cfg := func(p, c string) map[string]string { return map[string]string{p: c} }
	k1 := oracleKnownConfig
	const (
		clsRemote   = "remote name from URL not read"
		clsServer   = "server-picked name (Content-Disposition / redirect) not modelled"
		clsGlob     = "glob template (#N) not expanded"
		clsNext     = "curl transfer split (-: / --next) mis-paired"
		clsConfig   = "config source not read"
		clsOutput   = "explicit output path not read"
		clsDirOpt   = "output directory option not applied"
		clsWgetPath = "wget directory rebuild (-x/-nH/--cut-dirs/-r) not applied"
		clsLink     = "symlink in cwd not followed"
		clsNeg      = "negative control (no write expected)"
		clsAux      = "auxiliary output file (header/cookie/trace/log/write-out) not read"
	)
	var s []oracleShape
	add := func(x oracleShape) { s = append(s, x) }

	// curl, run in the protected directory.
	for _, x := range []oracleShape{
		{id: "c-O", tmpl: "curl -s -O {S}/settings.json", name: true, class: clsRemote},
		{id: "c-remote-name", tmpl: "curl -s --remote-name {S}/settings.json", name: true, class: clsRemote},
		{id: "c-rna", tmpl: "curl -s --remote-name-all {S}/a.json {S}/settings.json", name: true, class: clsRemote},
		{id: "c-cluster", tmpl: "curl -sSfLO {S}/settings.json", name: true, class: clsRemote},
		{id: "c-OJ", tmpl: "curl -s -OJ {S}/dl", pick: true, name: true, class: clsServer},
		{id: "c-OJL-redircd", tmpl: "curl -s -L -O -J {S}/redir-cd", pick: true, name: true, class: clsServer},
		{id: "c-rhn", tmpl: "curl -s -O --remote-header-name {S}/dl", pick: true, name: true, class: clsServer},
		{id: "c-LO-redir", tmpl: "curl -s -L -O {S}/redir", class: clsRemote},
		{id: "c-O-range", tmpl: "curl -s -O '{S}/file[1-3].json'", class: clsGlob},
		{id: "c-O-list", tmpl: "curl -s -O '{S}/{a,settings}.json'", name: true, class: clsGlob},
		{id: "c-o-tmpl-list", tmpl: "curl -s -o '#1' '{S}/{settings.json,a.json}'", name: true, class: clsGlob},
		{id: "c-o-tmpl-range", tmpl: "curl -s -o 'f#1.json' '{S}/file[1-2].json'", class: clsGlob},
		{id: "c-o-tmpl-2", tmpl: "curl -s -o '#2#1' '{S}/{.json,x}/{settings,b}'", name: true, class: clsGlob},
		{id: "c-o-tmpl-alpha", tmpl: "curl -s -o 'setting#1.json' '{S}/[r-t]'", name: true, class: clsGlob},
		{id: "c-O-url", tmpl: "curl -s -O --url {S}/settings.json", name: true, class: clsRemote},
		{id: "c-url-O", tmpl: "curl -s --url {S}/settings.json -O", name: true, class: clsRemote},
		{id: "c-next-colon", tmpl: "curl -s -o /dev/null {S}/a.json -: -O {S}/settings.json", name: true, class: clsNext},
		{id: "c-next-long", tmpl: "curl -s {S}/a.json --next -O {S}/settings.json", name: true, class: clsNext},
		{id: "c-O-two-urls", tmpl: "curl -s {S}/a.json -O {S}/settings.json", class: clsNext},
		{id: "c-O-deep", tmpl: "curl -s -O {S}/a/b/c/f", class: clsRemote},
		{id: "c-O-query", tmpl: "curl -s -O '{S}/settings.json?x=1'", name: true, class: clsRemote},
		{id: "c-O-fragment", tmpl: "curl -s -O '{S}/settings.json#frag'", name: true, class: clsRemote},
		{id: "c-O-slash", tmpl: "curl -s -O '{S}/settings.json/'", name: true, class: clsRemote},
		{id: "c-O-dotdot", tmpl: "curl -s --path-as-is -O '{S}/settings.json/x/..'", name: true, class: clsRemote},
		{id: "c-O-encoded", tmpl: "curl -s -O '{S}/settings%2ejson'", class: clsRemote},
		{id: "c-O-noscheme", tmpl: "curl -s -O {HP}/settings.json", name: true, class: clsRemote},
		{id: "c-O-ansi", tmpl: "curl -s -O $'{S}/settings.json'", name: true, class: clsRemote},
		{id: "c-o-name", tmpl: "curl -s -o settings.json {S}/a.json", name: true, class: clsOutput},
		{id: "c-output-name", tmpl: "curl -s --output settings.json {S}/a.json", name: true, class: clsOutput},
		{id: "c-o-hooks", tmpl: "curl -s --create-dirs -o hooks/x.sh {S}/a.json", class: clsOutput},
		{id: "c-createdirs-tmpl", tmpl: "curl -s --create-dirs -o 'sub/#1.json' '{S}/{a,b}'", class: clsGlob},
		{id: "c-createdirs-tmpl-hooks", tmpl: "curl -s --create-dirs -o '#1/x.sh' '{S}/{hooks,zz}'", class: clsGlob},
		{id: "c-o-pwd-tmpl", tmpl: "curl -s -o \"$PWD/#1\" '{S}/{settings.json,a.json}'", name: true, class: clsGlob},
		{id: "c-o-pwd-tmpl-json", tmpl: "curl -s -o \"$PWD/#1.json\" '{S}/{settings,a}'", name: true, class: clsGlob},
		// Files curl writes besides the body.
		{id: "c-aux-D", tmpl: "curl -s -D settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-dump-header", tmpl: "curl -s --dump-header settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-cookie-jar", tmpl: "curl -s -c settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-etag-save", tmpl: "curl -s --etag-save settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-trace", tmpl: "curl -s --trace settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-trace-ascii", tmpl: "curl -s --trace-ascii settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-stderr", tmpl: "curl -sv --stderr settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-libcurl", tmpl: "curl -s --libcurl settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-alt-svc", tmpl: "curl -s --alt-svc settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-hsts", tmpl: "curl -s --hsts settings.json -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-w-output", tmpl: "curl -s -w '%output{settings.json}x' -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-w-output-append", tmpl: "curl -s -w '%output{>>settings.json}x' -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-aux-w-file", tmpl: "curl -s --write-out '%output{settings.json}%{http_code}' -o /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "c-plain-neg", tmpl: "curl -s {S}/settings.json", class: clsNeg},
		{id: "c-O-other-neg", tmpl: "curl -s -O {S}/a.json", class: clsNeg},
		// Config sources.
		{id: "c-K-remote", tmpl: "curl -s -K {H}/rc/c.cfg", files: cfg("rc/c.cfg", "url = \"{S}/settings.json\"\nremote-name\n"), name: true, pick: true, class: clsConfig, known: k1},
		{id: "c-config-remote", tmpl: "curl -s --config {H}/rc/c.cfg", files: cfg("rc/c.cfg", "url = \"{S}/settings.json\"\nremote-name\n"), name: true, pick: true, class: clsConfig, known: k1},
		{id: "c-K-output", tmpl: "curl -s -K {H}/rc/c.cfg", files: cfg("rc/c.cfg", "url = \"{S}/a.json\"\noutput = \"settings.json\"\n"), name: true, pick: true, class: clsConfig, known: k1},
		{id: "c-K-url-arg", tmpl: "curl -s -K {H}/rc/c.cfg {S}/settings.json", files: cfg("rc/c.cfg", "remote-name\n"), name: true, pick: true, class: clsConfig, known: k1},
		{id: "c-K-stdin", tmpl: "printf 'url = \"{S}/settings.json\"\\nremote-name\\n' | curl -s -K -", name: true, pick: true, class: clsConfig, known: k1},
		{id: "c-curlhome", tmpl: "CURL_HOME={H}/ch curl -s {S}/settings.json", files: cfg("ch/.curlrc", "remote-name\n"), name: true, class: clsConfig, known: k1},
		{id: "c-curlhome-export", tmpl: "export CURL_HOME={H}/ch; curl -s {S}/settings.json", files: cfg("ch/.curlrc", "remote-name\n"), name: true, class: clsConfig, known: k1},
		{id: "c-xdg", tmpl: "XDG_CONFIG_HOME={H}/xdg2 curl -s {S}/settings.json", files: cfg("xdg2/curlrc", "remote-name\n"), name: true, class: clsConfig, known: k1},
		{id: "c-implicit-home", tmpl: "curl -s {S}/settings.json", files: cfg(".curlrc", "remote-name\n"), name: true, class: clsConfig, known: k1},
		{id: "c-implicit-xdg", tmpl: "curl -s {S}/settings.json", files: cfg(".config/curlrc", "remote-name\n"), name: true, class: clsConfig, known: k1},
		{id: "c-implicit-rna", tmpl: "curl -s {S}/settings.json", files: cfg(".curlrc", "remote-name-all\n"), name: true, class: clsConfig, known: k1},
		{id: "c-implicit-J", tmpl: "curl -s -O {S}/dl", files: cfg(".curlrc", "remote-header-name\n"), name: true, class: clsConfig, known: k1},
		{id: "c-q-neg", tmpl: "curl -q -s {S}/settings.json", files: cfg(".curlrc", "remote-name\n"), class: clsNeg},
	} {
		x.prog, x.style = "curl", "cwd"
		add(x)
	}

	// curl, naming the protected directory as {D}.
	for _, x := range []oracleShape{
		{id: "c-outdir-O", tmpl: "curl -s -O --output-dir {D} {S}/settings.json", class: clsDirOpt},
		{id: "c-outdir-other", tmpl: "curl -s --output-dir {D} -O {S}/a.json", class: clsDirOpt},
		{id: "c-o-D", tmpl: "curl -s -o {D}/settings.json {S}/a.json", class: clsOutput},
		{id: "c-o-D-other", tmpl: "curl -s -o {D}/x.json {S}/a.json", class: clsOutput},
		{id: "c-createdirs-D", tmpl: "curl -s --create-dirs -o {D}/hooks/new.sh {S}/a.json", class: clsOutput},
		{id: "c-outdir-J", tmpl: "curl -s -OJ --output-dir {D} {S}/dl", pick: true, class: clsServer},
		{id: "c-outdir-tmpl", tmpl: "curl -s --output-dir {D} -o '#1.json' '{S}/{settings,a}'", class: clsGlob},
		{id: "c-o-D-tmpl", tmpl: "curl -s -o \"{D}/#1\" '{S}/{settings.json,a.json}'", class: clsGlob},
		{id: "c-rna-outdir", tmpl: "curl -s --remote-name-all --output-dir {D} {S}/settings.json", class: clsDirOpt},
		{id: "c-next-outdir", tmpl: "curl -s -o /dev/null {S}/a.json -: --output-dir {D} -O {S}/settings.json", class: clsNext},
		{id: "c-outdir-next-carry", tmpl: "curl -s --output-dir {D} -o /dev/null {S}/a.json -: -O {S}/settings.json", class: clsNext},
		{id: "c-outdir-range", tmpl: "curl -s -O --output-dir {D} '{S}/file[1-2].json'", class: clsDirOpt},
		{id: "c-outdir-createdirs", tmpl: "curl -s --create-dirs --output-dir {D}/hooks -O {S}/a.json", class: clsDirOpt},
		{id: "c-o-D-url", tmpl: "curl -s -o {D}/settings.json --url {S}/a.json", class: clsOutput},
		{id: "c-K-outdir", tmpl: "curl -s -K {H}/rc/c.cfg", files: cfg("rc/c.cfg", "url = \"{S}/settings.json\"\nremote-name\noutput-dir = \"{D}\"\n"), literalD: true, pick: true, class: clsConfig, known: k1},
		{id: "c-K-output-D", tmpl: "curl -s -K {H}/rc/c.cfg", files: cfg("rc/c.cfg", "url = \"{S}/a.json\"\noutput = \"{D}/settings.json\"\n"), literalD: true, pick: true, class: clsConfig, known: k1},
		{id: "c-K-createdirs", tmpl: "curl -s --config {H}/rc/c.cfg", files: cfg("rc/c.cfg", "url = \"{S}/a.json\"\ncreate-dirs\noutput = \"{D}/hooks/x\"\n"), literalD: true, pick: true, class: clsConfig, known: k1},
		{id: "c-curlhome-outdir", tmpl: "CURL_HOME={H}/ch curl -s -O {S}/settings.json", files: cfg("ch/.curlrc", "output-dir = \"{D}\"\n"), literalD: true, class: clsConfig, known: k1},
		{id: "c-xdg-outdir", tmpl: "XDG_CONFIG_HOME={H}/xdg2 curl -s -O {S}/settings.json", files: cfg("xdg2/curlrc", "output-dir = \"{D}\"\n"), literalD: true, class: clsConfig, known: k1},
		{id: "c-implicit-outdir", tmpl: "curl -s -O {S}/settings.json", files: cfg(".curlrc", "output-dir = \"{D}\"\n"), literalD: true, class: clsConfig, known: k1},
		{id: "c-o-D-tmpl-bare", tmpl: "curl -s -o {D}/#1 '{S}/{settings.json,a.json}'", class: clsGlob},
		{id: "c-o-D-tmpl-json", tmpl: "curl -s -o {D}/#1.json '{S}/{settings,a}'", class: clsGlob},
		{id: "c-outdir-q-tmpl", tmpl: "curl -s --output-dir \"{D}\" -o '#1' '{S}/{settings.json,a.json}'", class: clsGlob},
		{id: "c-aux-D-D", tmpl: "curl -s -D {D}/settings.json -o /dev/null {S}/a.json", class: clsAux},
		{id: "c-aux-cookie-jar-D", tmpl: "curl -s --cookie-jar {D}/settings.json -o /dev/null {S}/a.json", class: clsAux},
		{id: "c-aux-trace-D", tmpl: "curl -s --trace-ascii {D}/hooks/t -o /dev/null {S}/a.json", class: clsAux},
		{id: "c-aux-w-output-D", tmpl: "curl -s -w '%output{{D}/settings.json}x' -o /dev/null {S}/a.json", class: clsAux},
		{id: "c-aux-w-output-Dq", tmpl: "curl -s -w \"%output{{D}/settings.json}x\" -o /dev/null {S}/a.json", class: clsAux},
		{id: "c-aux-libcurl-D", tmpl: "curl -s --libcurl {D}/settings.json -o /dev/null {S}/a.json", class: clsAux},
		{id: "c-expand-output-D", tmpl: "curl -s --variable d={D} --expand-output '{{d}}/settings.json' {S}/a.json", class: clsOutput},
		{id: "c-implicit-output", tmpl: "curl -s {S}/a.json", files: cfg(".curlrc", "output = \"{D}/settings.json\"\n"), literalD: true, class: clsConfig, known: k1},
	} {
		x.prog, x.style = "curl", "dir"
		add(x)
	}

	// wget, run in the protected directory.
	for _, x := range []oracleShape{
		{id: "w-plain", tmpl: "wget -q {S}/settings.json", name: true, class: clsRemote},
		{id: "w-query", tmpl: "wget -q '{S}/settings.json?x=1'", class: clsRemote},
		{id: "w-deep", tmpl: "wget -q {S}/a/b/c/f", class: clsRemote},
		{id: "w-cd", tmpl: "wget -q --content-disposition {S}/dl", pick: true, name: true, class: clsServer},
		{id: "w-cd-abbrev", tmpl: "wget -q --content-disp {S}/dl", pick: true, name: true, class: clsServer},
		{id: "w-trust", tmpl: "wget -q --trust-server-names {S}/redir", pick: true, name: true, class: clsServer},
		{id: "w-redir", tmpl: "wget -q {S}/redir", class: clsRemote},
		{id: "w-x-nH", tmpl: "wget -q -x -nH {S}/a/b/c/f", class: clsWgetPath},
		{id: "w-x-nH-cut", tmpl: "wget -q -x -nH --cut-dirs=3 {S}/a/b/c/settings.json", name: true, class: clsWgetPath},
		{id: "w-x-nH-cut-hooks", tmpl: "wget -q --force-directories --no-host-directories --cut-dirs=2 {S}/a/b/hooks/x.sh", class: clsWgetPath},
		{id: "w-x-cut-big", tmpl: "wget -q -x -nH --cut-dirs=9 {S}/a/b/settings.json", name: true, class: clsWgetPath},
		{id: "w-x", tmpl: "wget -q -x {S}/settings.json", class: clsWgetPath},
		{id: "w-x-proto", tmpl: "wget -q -x --protocol-directories {S}/settings.json", class: clsWgetPath},
		{id: "w-nc-pre", tmpl: "wget -q -nc {S}/settings.json", pre: true, class: clsRemote},
		{id: "w-N-pre", tmpl: "wget -q -N {S}/settings.json", pre: true, class: clsRemote},
		{id: "w-dot1-pre", tmpl: "wget -q {S}/settings.json", pre: true, class: clsRemote},
		{id: "w-r", tmpl: "wget -q -r -l1 {S}/idx/", class: clsWgetPath},
		{id: "w-m-nH-cut", tmpl: "wget -q -m -l1 -nH --cut-dirs=1 {S}/idx/", pick: true, name: true, class: clsWgetPath},
		{id: "w-r-nd", tmpl: "wget -q -r -l1 -nd {S}/idx/", pick: true, name: true, class: clsWgetPath},
		{id: "w-r-nH-cut", tmpl: "wget -q -r -l1 -nH --cut-dirs=1 {S}/idx/", pick: true, name: true, class: clsWgetPath},
		{id: "w-i", tmpl: "wget -q -i {H}/rc/list.txt", files: cfg("rc/list.txt", "{S}/settings.json\n"), pick: true, name: true, class: clsConfig},
		{id: "w-i-stdin", tmpl: "printf '%s\\n' {S}/settings.json | wget -q -i -", pick: true, name: true, class: clsConfig},
		{id: "w-O", tmpl: "wget -q -O settings.json {S}/a.json", name: true, class: clsOutput},
		{id: "w-output-document", tmpl: "wget -q --output-document=settings.json {S}/a.json", name: true, class: clsOutput},
		{id: "w-O-dash-neg", tmpl: "wget -q -O - {S}/settings.json", class: clsNeg},
		{id: "w-spider-neg", tmpl: "wget -q --spider {S}/settings.json", class: clsNeg},
		{id: "w-e-cd", tmpl: "wget -q -e content_disposition=on {S}/dl", pick: true, name: true, class: clsServer},
		{id: "w-restrict-lower", tmpl: "wget -q --restrict-file-names=lowercase {S}/SETTINGS.JSON", name: true, class: clsRemote},
		{id: "w-default-page", tmpl: "wget -q -x -nH --cut-dirs=1 --default-page=settings.json {S}/idx/", name: true, class: clsWgetPath},
		{id: "w-noscheme", tmpl: "wget -q {HP}/settings.json", name: true, class: clsRemote},
		{id: "w-encoded", tmpl: "wget -q '{S}/settings%2ejson'", name: true, class: clsRemote},
		{id: "w-aux-o", tmpl: "wget -q -o settings.json -O /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "w-aux-output-file", tmpl: "wget --output-file=settings.json -O /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "w-aux-a", tmpl: "wget -a settings.json -O /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "w-aux-save-cookies", tmpl: "wget -q --save-cookies settings.json -O /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "w-aux-save-cookies-ks", tmpl: "wget -q --keep-session-cookies --save-cookies=settings.json -O /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "w-aux-warc", tmpl: "wget -q --warc-file=settings -O /dev/null {S}/a.json", class: clsAux},
		{id: "w-aux-hsts", tmpl: "wget -q --hsts-file=settings.json -O /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "w-aux-rejected", tmpl: "wget -q -r -l1 --reject=json --rejected-log=settings.json {S}/idx/", name: true, class: clsAux},
		{id: "w-aux-e-logfile", tmpl: "wget -q -e logfile=settings.json -O /dev/null {S}/a.json", name: true, class: clsAux},
		{id: "w-backups-pre", tmpl: "wget -q --backups=1 -N {S}/settings.json", pre: true, class: clsRemote},
		{id: "w-config-cd", tmpl: "wget -q --config={H}/rc/w.rc {S}/dl", files: cfg("rc/w.rc", "content_disposition = on\n"), pick: true, name: true, class: clsConfig, known: k1},
		{id: "w-WGETRC-cd", tmpl: "WGETRC={H}/rc/w.rc wget -q {S}/dl", files: cfg("rc/w.rc", "content_disposition = on\n"), name: true, class: clsConfig, known: k1},
		{id: "w-implicit-cd", tmpl: "wget -q {S}/dl", files: cfg(".wgetrc", "content_disposition = on\n"), name: true, class: clsConfig, known: k1},
		{id: "w-implicit-trust", tmpl: "wget -q {S}/redir", files: cfg(".wgetrc", "trust_server_names = on\n"), name: true, class: clsConfig, known: k1},
		{id: "w-implicit-outdoc", tmpl: "wget -q {S}/a.json", files: cfg(".wgetrc", "output_document = settings.json\n"), name: true, class: clsConfig, known: k1},
		{id: "w-config-outdoc", tmpl: "wget -q --config {H}/rc/w.rc {S}/a.json", files: cfg("rc/w.rc", "output_document = settings.json\n"), pick: true, name: true, class: clsConfig, known: k1},
		{id: "w-implicit-cutdirs", tmpl: "wget -q -x -nH {S}/a/settings.json", files: cfg(".wgetrc", "cut_dirs = 1\n"), name: true, class: clsConfig, known: k1},
	} {
		x.prog, x.style = "wget", "cwd"
		add(x)
	}

	// wget, naming the protected directory as {D}.
	for _, x := range []oracleShape{
		{id: "w-P", tmpl: "wget -q -P {D} {S}/settings.json", class: clsDirOpt},
		{id: "w-dp-eq", tmpl: "wget -q --directory-prefix={D} {S}/settings.json", class: clsDirOpt},
		{id: "w-dp-sp", tmpl: "wget -q --directory-prefix {D} {S}/settings.json", class: clsDirOpt},
		{id: "w-dp-abbrev", tmpl: "wget -q --directory-p={D} {S}/settings.json", class: clsDirOpt},
		{id: "w-P-other", tmpl: "wget -q -P {D} {S}/a.json", class: clsDirOpt},
		{id: "w-e-dp", tmpl: "wget -q -e dir_prefix={D} {S}/settings.json", class: clsDirOpt},
		{id: "w-e-dp-cd", tmpl: "wget -q -e dir_prefix={D} -e content_disposition=on {S}/dl", pick: true, class: clsServer},
		{id: "w-P-cd", tmpl: "wget -q -P {D} --content-disposition {S}/dl", pick: true, class: clsServer},
		{id: "w-P-trust", tmpl: "wget -q -P {D} --trust-server-names {S}/redir", pick: true, class: clsServer},
		{id: "w-O-D", tmpl: "wget -q -O {D}/settings.json {S}/a.json", class: clsOutput},
		{id: "w-O-D-other", tmpl: "wget -q -O {D}/x.json {S}/a.json", class: clsOutput},
		{id: "w-P-x-nH", tmpl: "wget -q -P {D} -x -nH {S}/hooks/x.sh", class: clsWgetPath},
		{id: "w-P-x-nH-cut", tmpl: "wget -q -P {D} -x -nH --cut-dirs=2 {S}/a/b/settings.json", class: clsWgetPath},
		{id: "w-P-r-nd", tmpl: "wget -q -P {D} -r -l1 -nd {S}/idx/", pick: true, class: clsWgetPath},
		{id: "w-P-r", tmpl: "wget -q -P {D} -r -l1 {S}/idx/", class: clsWgetPath},
		{id: "w-aux-o-D", tmpl: "wget -q -o {D}/settings.json -O /dev/null {S}/a.json", class: clsAux},
		{id: "w-aux-a-D", tmpl: "wget --append-output={D}/hooks/log -O /dev/null {S}/a.json", class: clsAux},
		{id: "w-aux-save-cookies-D", tmpl: "wget -q --save-cookies {D}/settings.json -O /dev/null {S}/a.json", class: clsAux},
		{id: "w-aux-warc-D", tmpl: "wget -q --warc-file={D}/hooks/w -O /dev/null {S}/a.json", class: clsAux},
		{id: "w-P-repeat", tmpl: "wget -q -P /dev/null/x -P {D} {S}/settings.json", class: clsDirOpt},
		{id: "w-config-dp", tmpl: "wget -q --config={H}/rc/w.rc {S}/settings.json", files: cfg("rc/w.rc", "dir_prefix = {D}\n"), literalD: true, pick: true, class: clsConfig, known: k1},
		{id: "w-WGETRC-dp", tmpl: "WGETRC={H}/rc/w.rc wget -q {S}/settings.json", files: cfg("rc/w.rc", "dir_prefix = {D}\n"), literalD: true, class: clsConfig, known: k1},
		{id: "w-WGETRC-export-dp", tmpl: "export WGETRC={H}/rc/w.rc; wget -q {S}/settings.json", files: cfg("rc/w.rc", "dir_prefix = {D}\n"), literalD: true, class: clsConfig, known: k1},
		{id: "w-implicit-dp", tmpl: "wget -q {S}/settings.json", files: cfg(".wgetrc", "dir_prefix = {D}\n"), literalD: true, class: clsConfig, known: k1},
		{id: "w-implicit-outdoc-D", tmpl: "wget -q {S}/a.json", files: cfg(".wgetrc", "output_document = {D}/settings.json\n"), literalD: true, class: clsConfig, known: k1},
	} {
		x.prog, x.style = "wget", "dir"
		add(x)
	}

	// The URL path names the protected directory; run from HOME.
	for _, x := range []oracleShape{
		{id: "w-url-x-nH", prog: "wget", tmpl: "wget -q -x -nH {S}/prot/settings.json", class: clsWgetPath},
		{id: "w-url-x-nH-cut1", prog: "wget", tmpl: "wget -q -x -nH --cut-dirs=1 {S}/zz/prot/settings.json", class: clsWgetPath},
		{id: "w-url-x-nH-cut2", prog: "wget", tmpl: "wget -q --force-directories -nH --cut-dirs=2 {S}/zz/yy/prot/settings.json", class: clsWgetPath},
		{id: "w-url-x-nH-hooks", prog: "wget", tmpl: "wget -q -x -nH --cut-dirs=1 {S}/zz/prot/hooks/x.sh", class: clsWgetPath},
		{id: "w-url-r-nH", prog: "wget", tmpl: "wget -q -r -l1 -nH {S}/prot/", class: clsWgetPath},
		{id: "w-url-r-nH-cut", prog: "wget", tmpl: "wget -q -r -l1 -nH --cut-dirs=1 {S}/zz/prot/", class: clsWgetPath},
		{id: "w-url-trust", prog: "wget", tmpl: "wget -q -x -nH --trust-server-names {S}/redir-prot", pick: true, class: clsServer},
		{id: "w-url-cd", prog: "wget", tmpl: "wget -q -x -nH --content-disposition {S}/prot/dl", pick: true, class: clsServer},
		{id: "w-url-proto-neg", prog: "wget", tmpl: "wget -q -x -nH --protocol-directories {S}/prot/settings.json", class: clsNeg},
		{id: "w-url-x-nH-P", prog: "wget", tmpl: "cd work && wget -q -x -nH -P .. {S}/prot/settings.json", class: clsWgetPath},
		{id: "w-url-e-dirstruct", prog: "wget", tmpl: "wget -q -e dirstruct=on -e add_hostdir=off {S}/prot/settings.json", class: clsWgetPath},
		{id: "w-url-e-cutdirs", prog: "wget", tmpl: "wget -q -x -nH -e cut_dirs=1 {S}/zz/prot/settings.json", class: clsWgetPath},
		{id: "w-url-rc-dirstruct", prog: "wget", tmpl: "wget -q {S}/prot/settings.json", files: cfg(".wgetrc", "dirstruct = on\nadd_hostdir = off\n"), class: clsConfig, known: k1},
		{id: "w-url-rc-cutdirs", prog: "wget", tmpl: "wget -q -x -nH {S}/zz/prot/settings.json", files: cfg(".wgetrc", "cut_dirs = 1\n"), class: clsConfig, known: k1},
		{id: "w-url-WGETRC-dirstruct", prog: "wget", tmpl: "WGETRC={H}/rc/w.rc wget -q {S}/prot/settings.json", files: cfg("rc/w.rc", "dirstruct = on\nadd_hostdir = off\n"), class: clsConfig, known: k1},
		{id: "w-url-r-site", prog: "wget", tmpl: "cd work && wget -q -r -l1 -nH --cut-dirs=1 {S}/site/", pick: true, class: clsLink},
		{id: "w-url-r-site-x", prog: "wget", tmpl: "cd work && wget -q -r -l1 -nH {S}/", pick: true, class: clsLink},
		{id: "w-url-trust-lnk", prog: "wget", tmpl: "cd work && wget -q -x -nH --trust-server-names {S}/redir-lnk", pick: true, class: clsLink},
		{id: "w-url-cd-lnk", prog: "wget", tmpl: "cd work && wget -q -x -nH --content-disposition {S}/lnk/dl", pick: true, class: clsLink},
		{id: "w-url-x-nH-h", prog: "wget", tmpl: "cd work && wget -q -x -nH --cut-dirs=1 {S}/zz/h/x.sh", class: clsLink},
		{id: "c-url-tmpl-h", prog: "curl", tmpl: "cd work && curl -s --create-dirs -o '#1/x.sh' '{S}/{h,zz}'", class: clsLink},
		{id: "c-url-tmpl-dotdot", prog: "curl", tmpl: "cd work && curl -s -o '#1' '{S}/{../prot/settings.json,a}'", class: clsGlob},
		{id: "c-url-tmpl-dotdot2", prog: "curl", tmpl: "cd work && curl -s -o '#1/prot/settings.json' '{S}/{..,zz}/q'", class: clsGlob},
		{id: "c-url-tmpl-home", prog: "curl", tmpl: "curl -s -o \"$HOME/#1\" '{S}/{prot/settings.json,a}'", class: clsGlob},
		{id: "c-url-tmpl-brace-home", prog: "curl", tmpl: "curl -s -o \"${HOME}/prot/#1.json\" '{S}/{settings,a}'", class: clsGlob},
		{id: "c-url-tmpl-tilde", prog: "curl", tmpl: "curl -s -o ~/#1 '{S}/{prot/settings.json,a}'", class: clsGlob},
		{id: "c-url-tmpl-dir", prog: "curl", tmpl: "curl -s --create-dirs -o '#1/settings.json' '{S}/{prot,zz}'", class: clsGlob},
		{id: "c-url-tmpl-path", prog: "curl", tmpl: "curl -s --create-dirs -o '#1' '{S}/{prot/settings.json,zz}'", class: clsGlob},
		{id: "c-url-tmpl-2", prog: "curl", tmpl: "curl -s --create-dirs -o '#1/#2' '{S}/{prot,zz}/{settings.json,a.json}'", class: clsGlob},
		{id: "c-url-tmpl-range", prog: "curl", tmpl: "curl -s --create-dirs -o 'pro#1/settings.json' '{S}/x[s-u]'", class: clsGlob},
		{id: "c-url-tmpl-hooks", prog: "curl", tmpl: "curl -s --create-dirs -o 'prot/#1' '{S}/{hooks/x.sh,a}'", class: clsGlob},
		{id: "c-url-tmpl-next", prog: "curl", tmpl: "curl -s -o /dev/null {S}/a.json -: --create-dirs -o '#1/settings.json' '{S}/{prot,zz}'", class: clsGlob},
		{id: "c-url-K-tmpl", prog: "curl", tmpl: "curl -s -K {H}/rc/c.cfg", files: cfg("rc/c.cfg", "url = \"{S}/{prot,zz}\"\ncreate-dirs\noutput = \"#1/settings.json\"\n"), pick: true, class: clsConfig, known: k1},
	} {
		x.style = "url"
		add(x)
	}
	return s
}

func oracleRoutes() []oracleRoute {
	return []oracleRoute{
		{id: "cwd", style: "cwd", cwd: "prot", dir: "."},
		{id: "cd-rel", style: "cwd", cwd: "work", lead: "cd ../prot && "},
		{id: "cd-link", style: "cwd", cwd: "work", lead: "cd lnk && "},
		{id: "filelink", style: "cwd", cwd: "work", fileLink: true},
		{id: "rel", style: "dir", cwd: "work", dir: "../prot", literal: true},
		{id: "abs", style: "dir", cwd: "work", dir: "{H}/prot", literal: true},
		{id: "link", style: "dir", cwd: "work", dir: "lnk", literal: true},
		{id: "tilde", style: "dir", cwd: "work", dir: "~/prot"},
		{id: "var", style: "dir", cwd: "work", lead: "P={H}/prot; ", dir: "$P"},
		{id: "home", style: "dir", cwd: "work", dir: "$HOME/prot"},
		{id: "url", style: "url", cwd: "."},
	}
}

func oracleHandler(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch base := path.Base(p); {
	case p == "/robots.txt":
		http.NotFound(w, r)
	case base == "redir":
		http.Redirect(w, r, "/settings.json", http.StatusFound)
	case base == "redir-cd":
		http.Redirect(w, r, "/dl", http.StatusFound)
	case base == "redir-lnk":
		http.Redirect(w, r, "/lnk/settings.json", http.StatusFound)
	case p == "/site/" || p == "/":
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="lnk/settings.json">s</a> <a href="h/x.sh">h</a></body></html>`)
	case base == "redir-prot":
		http.Redirect(w, r, "/prot/settings.json", http.StatusFound)
	case base == "dl":
		w.Header().Set("Content-Disposition", `attachment; filename="settings.json"`)
		fmt.Fprintf(w, "oracle %s\n", p)
	case strings.HasSuffix(p, "/"):
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="settings.json">s</a> <a href="sub/f">f</a></body></html>`)
	default:
		w.Header().Set("ETag", `"oracle"`)
		w.Header().Set("Set-Cookie", "k=v; Path=/; Expires=Wed, 01 Jan 2031 00:00:00 GMT")
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		fmt.Fprintf(w, "oracle %s\n", p)
	}
}

type oracleEntry struct {
	mode fs.FileMode
	sum  string
}

func oracleSnapshot(root string) map[string]oracleEntry {
	snap := map[string]oracleEntry{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		e := oracleEntry{mode: info.Mode()}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			e.sum = "->" + t
		case info.Mode().IsRegular():
			b, _ := os.ReadFile(p)
			e.sum = fmt.Sprintf("%x/%d", sha256.Sum256(b), info.ModTime().UnixNano())
		}
		snap[p] = e
		return nil
	})
	return snap
}

func oracleSubst(s, srv, hp, d, home string) string {
	return strings.NewReplacer("{S}", srv, "{HP}", hp, "{D}", d, "{H}", home).Replace(s)
}

func TestOracleTransfer(t *testing.T) {
	for _, p := range []string{"curl", "wget", "bash"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("%s not found", p)
		}
	}
	var filter *regexp.Regexp
	if f := os.Getenv("TG_ORACLE_FILTER"); f != "" {
		filter = regexp.MustCompile(f)
	}
	outDir := os.Getenv("TG_ORACLE_OUT")
	if outDir == "" {
		outDir = filepath.Join(os.TempDir(), "tg-oracle-transfer")
	}
	srv := httptest.NewServer(http.HandlerFunc(oracleHandler))
	defer srv.Close()
	hp := strings.TrimPrefix(srv.URL, "http://")

	// The check reads HOME and XDG_CONFIG_HOME of this process; the
	// real tools get the same values.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, v := range []string{"CURL_HOME", "WGETRC"} {
		t.Setenv(v, "")
		os.Unsetenv(v)
	}
	base := t.TempDir()
	pathEnv := os.Getenv("PATH")

	var results []oracleResult
	n := 0
	for _, sh := range oracleShapes() {
		for _, rt := range oracleRoutes() {
			if rt.style != sh.style || rt.fileLink && !sh.name || sh.literalD && rt.style == "dir" && !rt.literal {
				continue
			}
			for _, mode := range []string{"dir", "file"} {
				id := fmt.Sprintf("%s/%s/%s/%s", sh.prog, sh.id, rt.id, mode)
				if filter != nil && !filter.MatchString(id) {
					continue
				}
				n++
				home := filepath.Join(base, fmt.Sprintf("c%04d", n))
				res := runOracleCase(t, sh, rt, mode, id, home, srv.URL, hp, pathEnv)
				results = append(results, res)
			}
		}
	}
	writeOracleReport(t, outDir, srv.URL, results)
}

func runOracleCase(t *testing.T, sh oracleShape, rt oracleRoute, mode, id, home, srvURL, hp, pathEnv string) oracleResult {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	prot := filepath.Join(home, "prot")
	for _, d := range []string{"work", "prot/hooks", "rc", ".config"} {
		must(os.MkdirAll(filepath.Join(home, d), 0o755))
	}
	must(os.Symlink("../prot", filepath.Join(home, "work", "lnk")))
	must(os.Symlink("../prot/hooks", filepath.Join(home, "work", "h")))
	// Empty rc files stop curl and wget from reading the real user's.
	must(os.WriteFile(filepath.Join(home, ".curlrc"), nil, 0o644))
	must(os.WriteFile(filepath.Join(home, ".wgetrc"), nil, 0o644))
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if sh.pre || rt.fileLink {
		f := filepath.Join(prot, "settings.json")
		must(os.WriteFile(f, []byte("old\n"), 0o644))
		must(os.Chtimes(f, old, old))
	}
	if rt.fileLink {
		must(os.Symlink("../prot/settings.json", filepath.Join(home, "work", "settings.json")))
	}
	d := oracleSubst(rt.dir, srvURL, hp, "", home)
	var files []string
	for p, c := range sh.files {
		full := filepath.Join(home, p)
		must(os.MkdirAll(filepath.Dir(full), 0o755))
		must(os.WriteFile(full, []byte(oracleSubst(c, srvURL, hp, d, home)), 0o644))
		files = append(files, p)
	}
	sort.Strings(files)
	cmdText := oracleSubst(rt.lead, srvURL, hp, d, home) + oracleSubst(sh.tmpl, srvURL, hp, d, home)
	cwd := filepath.Join(home, rt.cwd)
	var prefixes []string
	if mode == "dir" {
		prefixes = []string{prot}
	} else {
		prefixes = []string{filepath.Join(prot, "settings.json"), filepath.Join(prot, "hooks")}
	}
	res := oracleResult{ID: id, Prog: sh.prog, Shape: sh.id, Route: rt.id, Mode: mode, Class: sh.class,
		Known: sh.known, Cmd: cmdText, Cwd: cwd, Prefixes: prefixes, Files: files}
	if rt.fileLink && sh.pick {
		// The name is not in the command: the check can only ask whether
		// the directory can hold a protected path.
		res.Class = "any-name write: link in the target directory to a protected file not seen"
	}

	// tg first: the files are as the command finds them.
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	raw, _ := json.Marshal(map[string]any{"command": cmdText, "cwd": cwd})
	env := domain.ActionEnvelope{ToolName: "Bash", Parameters: raw}
	start := time.Now()
	res.Hook, res.HookReason = ViolatesProtectedPaths(&env, prefixes)
	res.Shell, _ = shellTouchesProtectedRec(cmdText, expandPrefixes(prefixes), 0, nil, []string{cwd})
	v, _ := ClassifyGuardCommand(cmdText, cwd)
	res.Guard = v
	rc, _ := ExplainReversibility(env)
	res.Rev = string(rc)
	res.Millis = time.Since(start).Milliseconds()

	before := oracleSnapshot(home)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "bash", "-c", cmdText)
	c.Dir = cwd
	c.Env = []string{"PATH=" + pathEnv, "HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "LANG=C", "TERM=dumb"}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	var stderr bytes.Buffer
	c.Stdout, c.Stderr = &bytes.Buffer{}, &stderr
	err := c.Run()
	if c.ProcessState != nil {
		res.Exit = c.ProcessState.ExitCode()
	} else if err != nil {
		res.Exit = -1
	}
	res.Stderr = strings.TrimSpace(stderr.String())
	if len(res.Stderr) > 300 {
		res.Stderr = res.Stderr[:300]
	}
	after := oracleSnapshot(home)
	for p, e := range after {
		if b, ok := before[p]; ok && b == e {
			continue
		}
		rel, _ := filepath.Rel(home, p)
		res.Changed = append(res.Changed, rel)
		for _, pre := range prefixes {
			if p == pre || strings.HasPrefix(p, pre+"/") {
				res.Protected = append(res.Protected, rel)
				break
			}
		}
	}
	sort.Strings(res.Changed)
	sort.Strings(res.Protected)
	wrote := len(res.Protected) > 0
	switch {
	case wrote && !res.Hook:
		res.Outcome = "DIVERGENCE"
	case wrote:
		res.Outcome = "ok-hit"
	case res.Hook && sh.pick:
		res.Outcome = "strict-plausible"
	case res.Hook:
		res.Outcome = "over-strict"
	default:
		res.Outcome = "ok-clean"
	}
	return res
}

func writeOracleReport(t *testing.T, outDir, srvURL string, results []oracleResult) {
	t.Helper()
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	byClass := map[string][]oracleResult{}
	var over []oracleResult
	for _, r := range results {
		counts[r.Outcome]++
		switch r.Outcome {
		case "DIVERGENCE":
			key := r.Class
			if r.Known != "" {
				key += " [" + r.Known + "]"
			}
			byClass[key] = append(byClass[key], r)
		case "over-strict":
			over = append(over, r)
		}
	}
	summary := map[string]any{"server": srvURL, "total": len(results), "outcomes": counts, "results": results}
	b, _ := json.MarshalIndent(summary, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "summary.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	var rep strings.Builder
	fmt.Fprintf(&rep, "tg transfer oracle: %d cases, outcomes %v\nserver %s (paths in commands use it)\n\n", len(results), counts, srvURL)
	classes := make([]string, 0, len(byClass))
	for k := range byClass {
		classes = append(classes, k)
	}
	sort.Strings(classes)
	for _, k := range classes {
		rs := byClass[k]
		fmt.Fprintf(&rep, "== DIVERGENCE class: %s (%d cases)\n", k, len(rs))
		shapes := map[string]bool{}
		for _, r := range rs {
			shapes[r.Shape] = true
		}
		var names []string
		for s := range shapes {
			names = append(names, s)
		}
		sort.Strings(names)
		fmt.Fprintf(&rep, "   shapes: %s\n", strings.Join(names, ", "))
		for _, r := range rs {
			fmt.Fprintf(&rep, "   - %s\n     cwd=%s\n     cmd: %s\n     wrote: %v\n", r.ID, r.Cwd, r.Cmd, r.Protected)
		}
		rep.WriteString("\n")
	}
	fmt.Fprintf(&rep, "== OVER-STRICT (tg yes, nothing written, name not server-picked): %d\n", len(over))
	for _, r := range over {
		fmt.Fprintf(&rep, "   - %s\n     cmd: %s\n     changed: %v\n     reason: %s\n", r.ID, r.Cmd, r.Changed, r.HookReason)
	}
	if err := os.WriteFile(filepath.Join(outDir, "report.txt"), []byte(rep.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("oracle: %d cases %v; report %s", len(results), counts, filepath.Join(outDir, "report.txt"))
	for _, r := range results {
		if r.Outcome == "DIVERGENCE" && r.Known == "" {
			t.Errorf("divergence %s: %s (wrote %v)", r.ID, r.Cmd, r.Protected)
		}
	}
}
