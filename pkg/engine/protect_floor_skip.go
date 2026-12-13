package engine

import (
	"encoding/json"
	"strings"
	"unicode"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// floorSkipProgs are the programs a call can run and still skip the floor
// of ViolatesProtectedPaths: each prints names, sizes or text and writes
// no file, whatever its options. printf is here without -v (checked in
// floorSkips), which sets a shell variable.
var floorSkipProgs = map[string]bool{
	"echo": true, "printf": true, "ls": true, "du": true, "stat": true,
	"pwd": true, "true": true, "basename": true, "dirname": true,
	"realpath": true, "readlink": true,
}

// floorSkipParams are the Bash parameters a call that skips the floor can
// have, besides the working-directory names of workDirParamNames.
var floorSkipParams = map[string]bool{
	"command": true, "description": true, "timeout": true,
	"runinbackground": true, "dangerouslydisablesandbox": true,
}

// floorSkips reports whether the frozen floor (mainfloor) can be skipped
// for env after violatesProtectedPaths allowed it: a Bash command made
// only of programs in floorSkipProgs and of the filters of
// metadataPipeFilters with no file operand, joined by ;, &&, ||, | or &,
// with no # comment (the tokenizer drops its text). Such a
// command writes no file, so the floor cannot find a protected write in
// it, while 22ed838 times out or goes over its directory limit on some of
// them in a large directory (echo '*/*' in $HOME). Any character that can
// start a redirection, an expansion, a substitution, a group or a zsh glob
// qualifier (< > $ ` ( ) { } \ and a line break) keeps the floor, and so
// does a quoted or unknown program name, an assignment before it and any
// other parameter.
func floorSkips(env *domain.ActionEnvelope) bool {
	if strings.ToLower(strings.TrimSpace(env.ToolName)) != "bash" {
		return false
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(env.Parameters, &params); err != nil {
		return false
	}
	var cmd string
	for k, v := range params {
		var b strings.Builder
		for _, r := range k {
			if !strings.ContainsRune("_-. ", r) {
				b.WriteRune(unicode.ToLower(r))
			}
		}
		name := b.String()
		if !floorSkipParams[name] && !workDirParamNames[name] {
			return false
		}
		if k == "command" {
			if err := json.Unmarshal(v, &cmd); err != nil {
				return false
			}
		} else if name == "command" {
			return false
		}
	}
	if strings.TrimSpace(cmd) == "" || strings.ContainsAny(cmd, "<>$`(){}\\\n\r#") {
		return false
	}
	toks := tokenizeShellZsh(cmd)
	for _, t := range toks {
		if t.kind != tokWord && t.kind != tokSep {
			return false
		}
	}
	segs := splitShellSegments(toks)
	if len(segs) == 0 {
		return false
	}
	for _, seg := range segs {
		words := commandWords(seg)
		if len(words) == 0 || len(words) != len(seg) {
			return false
		}
		w := words[0]
		if w.unresolved || w.raw != w.value {
			return false
		}
		// head, tail, wc, sort and uniq with no file operand read
		// standard input and write nothing (filterArgsOK refuses sort -o).
		if letters, ok := metadataPipeFilters[w.value]; ok {
			args := make([]string, 0, len(words)-1)
			for _, a := range words[1:] {
				if a.unresolved {
					return false
				}
				args = append(args, a.value)
			}
			if !filterArgsOK(w.value, letters, args) {
				return false
			}
			continue
		}
		if !floorSkipProgs[w.value] {
			return false
		}
		if w.value == "printf" {
			for _, a := range words[1:] {
				if a.unresolved || strings.HasPrefix(a.value, "-") && strings.Contains(a.value, "v") {
					return false
				}
				if a.value == "--" || !strings.HasPrefix(a.value, "-") {
					break
				}
			}
		}
	}
	return true
}
