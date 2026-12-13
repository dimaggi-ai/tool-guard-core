package engine

import "strings"

// Files a download or a decoder wrote, used by a later program of the same
// command text. A program can run a file it is given in ways the guard does
// not model one by one: a package manager runs the build scripts of a
// package file (pip install ./p.tar.gz, npm install ./p.tgz, dpkg -i
// ./p.deb), a build tool runs the recipes of a build file (make -f m.mk,
// cmake -P s.cmake), an editor or a client runs the commands of a startup
// file (vim -u v.vim, ssh -F c.cfg with ProxyCommand). The guard does not
// list every such program. It inverts the rule instead:
//
//   - a program that names a fetched file in its words (an operand, the
//     value of an option, a field of a word such as "source v.vim") asks,
//     unless it is a known data consumer (guardConsumes) or a program that
//     only moves, lists or checks files (guardFetchedFileUsers);
//   - a program that loads files from its working directory without naming
//     them (make reads Makefile, pytest reads conftest.py, npm reads
//     package.json and .npmrc, go reads the *.go files) asks when the text
//     fetched a file under that directory, or wrote fetched files under
//     names the guard does not know (guardCwdLoaders);
//   - an interpreter asks when the text fetched a file under the working
//     directory that it may import from there (python3 -c … with a fetched
//     sitecustomize.py or json.py next to it).

// guardFetchedFileUsers take a fetched file as an operand without running
// it: they copy, move, link, list, check, sign or remove it. The copies are
// followed by guardNames.copy, so a copy that runs later is still checked.
var guardFetchedFileUsers = map[string]bool{
	"cp": true, "mv": true, "install": true, "ln": true, "gcp": true, "rsync": true, "scp": true,
	"ditto": true, "dd": true, "split": true, "csplit": true, "gsplit": true, "gcsplit": true,
	"ls": true, "stat": true, "du": true, "touch": true, "mkdir": true, "rmdir": true, "rm": true,
	"chmod": true, "chown": true, "chgrp": true, "unlink": true, "sync": true, "truncate": true,
	"7z": true, "7za": true, "7zz": true, "zipinfo": true, "zcat": true, "bzcat": true, "xzcat": true,
	"zstdcat": true, "cosign": true, "minisign": true, "signify": true, "ssh-keygen": true,
	"wc": true, "file": true, "cmp": true, "diff": true, "mktemp": true, "curl": true, "wget": true,
}

// guardCwdLoaders are the programs that read files of their working
// directory as code or as configuration that runs commands, without the
// command naming them: build tools (Makefile, build.ninja, CMakeLists.txt,
// meson.build, SConstruct, Rakefile, justfile), test and task runners
// (conftest.py, tox.ini, noxfile.py, .pre-commit-config.yaml), and package
// managers that read a project file of the directory (package.json, .npmrc,
// pyproject.toml, Gemfile, Cargo.toml and build.rs, go.mod and the *.go
// files, pom.xml, build.gradle, composer.json, mix.exs).
var guardCwdLoaders = map[string]bool{
	"make": true, "gmake": true, "bmake": true, "ninja": true, "cmake": true, "meson": true,
	"scons": true, "rake": true, "just": true, "task": true, "invoke": true, "fab": true,
	"pytest": true, "py.test": true, "tox": true, "nox": true, "pre-commit": true,
	"npm": true, "npx": true, "pnpm": true, "pnpx": true, "yarn": true, "bun": true, "deno": true,
	"poetry": true, "pdm": true, "uv": true, "uvx": true, "hatch": true, "pipenv": true,
	"bundle": true, "bundler": true, "cargo": true, "go": true, "mvn": true, "gradle": true,
	"gradlew": true, "ant": true, "sbt": true, "mill": true, "dotnet": true, "composer": true,
	"mix": true, "swift": true, "zig": true, "stack": true, "cabal": true, "dune": true,
	"bazel": true, "bazelisk": true, "buck2": true, "earthly": true, "tilt": true,
	"docker-compose": true, "ansible-playbook": true, "vagrant": true, "terraform": true,
	"tofu": true, "pulumi": true, "direnv": true,
}

// guardImportExts are the files an interpreter family may import from its
// working directory: Python puts the directory of the script, or the
// working directory for -c and -m, first on its module path, and reads
// sitecustomize.py and usercustomize.py from it.
var guardImportExts = map[string][]string{
	"python": {".py", ".pyc", ".pth", ".so"},
	"node":   {".js", ".mjs", ".cjs", ".node"},
	"ruby":   {".rb", ".so"},
	"perl":   {".pm", ".pl", ".so"},
	"php":    {".php"},
}

// guardImportFamily is the family of guardImportExts the interpreter prog
// belongs to, or "".
func guardImportFamily(prog string) string {
	switch {
	case prog == "python" || prog == "python2" || prog == "python3" || strings.HasPrefix(prog, "python3.") ||
		prog == "pypy" || prog == "pypy3" || prog == "ipython" || prog == "ipython3":
		return "python"
	case prog == "node" || prog == "nodejs" || prog == "ts-node" || prog == "tsx":
		return "node"
	case prog == "ruby" || prog == "irb":
		return "ruby"
	case prog == "perl":
		return "perl"
	case prog == "php":
		return "php"
	}
	return ""
}

// namesFetched reports whether a word of args names a file a download or
// a decoder in the text wrote, or a directory that holds one: the word
// itself, the value after "=" in it (--script=./s.lua,
// include.path=g.cfg), the value glued to a short option (-fm.mk), or a
// field of it separated by white space, "," or ":" (vim -c 'source v.vim').
func (n *guardNames) namesFetched(args []shellToken, cwd string) bool {
	if n == nil || len(n.files) == 0 && len(n.prefixes) == 0 && !n.fetchedAny {
		return false
	}
	check := func(w shellToken) bool {
		if n.fetchedAny && !w.unresolved && (w.value == "." || w.value == "./") {
			// curl … | tar xz && pip install .: the working directory may
			// hold the files the download unpacked.
			return true
		}
		if f, ok := n.file(w, cwd); ok && f.kind == guardFileFetched {
			return true
		}
		return !w.unresolved && w.value != "" && n.fetchedUnder(guardNameKey(w.value, cwd))
	}
	for _, a := range args {
		if a.kind != tokWord {
			continue
		}
		if check(a) {
			return true
		}
		if a.unresolved {
			continue
		}
		v := a.value
		var parts []string
		if _, after, ok := strings.Cut(v, "="); ok {
			parts = append(parts, after)
			v = after
		}
		if len(v) > 2 && v[0] == '-' && v[1] != '-' {
			parts = append(parts, v[2:])
		}
		parts = append(parts, strings.FieldsFunc(v, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\n' || r == ',' || r == ':' || r == '='
		})...)
		for _, p := range parts {
			if p != "" && p != a.value && check(plainWord(p)) {
				return true
			}
		}
	}
	return false
}

// fetchedNear reports whether the text wrote a fetched file under the
// working directory cwd whose name ends with one of exts (any name when
// exts is nil), or, after cd, anywhere under a relative name.
func (n *guardNames) fetchedNear(cwd string, exts []string) bool {
	if n == nil {
		return false
	}
	// The key of cwd, read like the file keys (backslashes on Windows).
	prefix := strings.TrimSuffix(guardNameKey(".", cwd), "/") + "/"
	for k, f := range n.files {
		if f.kind != guardFileFetched || !strings.HasPrefix(k, prefix) && !n.moved {
			continue
		}
		if exts == nil {
			return true
		}
		for _, e := range exts {
			if strings.HasSuffix(k, e) {
				return true
			}
		}
	}
	for _, p := range n.prefixes {
		if p.f.kind == guardFileFetched && (strings.HasPrefix(p.prefix, prefix) || n.moved) && exts == nil {
			return true
		}
	}
	return false
}

// guardFetchedCwd asks when the program prog, which the text did not
// write, loads files of its working directory that a download or a decoder
// in the text may have written there (guardCwdLoaders, guardImportExts).
func guardFetchedCwd(prog string, n *guardNames, cwd string, res *guardResult) {
	if n == nil {
		return
	}
	if guardCwdLoaders[prog] && (n.fetchedAny || n.fetchedNear(cwd, nil)) {
		// curl -O …/Makefile && make; curl … | tar xz && npm install.
		res.raise(guardAsk, "the command runs "+prog+", which loads files of its working directory, after a download or a decoder in the same command wrote files there")
		return
	}
	if fam := guardImportFamily(prog); fam != "" && (n.fetchedAny || n.fetchedNear(cwd, guardImportExts[fam])) {
		res.raise(guardAsk, "the command runs "+prog+" in a directory where a download or a decoder in the same command wrote files it may import")
		return
	}
	if prog == "git" && n.wroteGitRun(cwd) {
		// echo … > .git/hooks/pre-commit; git commit
		res.raise(guardAsk, "the command runs git after the same command wrote a hook or the configuration of the repository, which git runs")
	}
}

// wroteGitRun reports whether the text wrote, by any means, a file of the
// repository at cwd that git runs or reads commands from: a hook under
// .git/hooks or the file .git/config.
func (n *guardNames) wroteGitRun(cwd string) bool {
	prefix := strings.TrimSuffix(guardNameKey(".", cwd), "/") + "/"
	run := func(k string) bool {
		rel, ok := strings.CutPrefix(k, prefix)
		return ok && (rel == ".git/hooks" || strings.HasPrefix(rel, ".git/hooks/") || rel == ".git/config")
	}
	for k := range n.files {
		if run(k) {
			return true
		}
	}
	for _, p := range n.prefixes {
		if run(strings.TrimSuffix(p.prefix, "/")) || strings.HasPrefix(p.prefix, prefix+".git/hooks/") {
			return true
		}
	}
	return false
}
