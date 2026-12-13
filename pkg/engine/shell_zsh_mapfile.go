package engine

import "strings"

// zsh/mapfile ties the special associative array mapfile to the file
// system: each key is a file name and its value the file's text. After
// zmodload zsh/mapfile (in the command, or earlier in a startup file) an
// assignment to an element writes the file, and unset removes it:
//
//	mapfile[prot/f]=text          ${mapfile[prot/f]::=text}
//	mapfile+=([prot/f]=text)      mapfile=(prot/f text)
//	set -A mapfile prot/f text    unset 'mapfile[prot/f]'
//
// These are writes, so mapfileTargets returns their keys as write targets
// beside the redirections. A key that holds an expansion, or a whole-array
// write the check cannot read (read -A mapfile, mapfile=(${(kv)m})), is
// unresolved. Reading ${mapfile[f]} writes nothing and is not a target.
func mapfileTargets(toks []shellToken) []redirTarget {
	var out []redirTarget
	add := func(key string, unresolved bool) {
		if strings.IndexByte(key, shellUnresolvedMark) >= 0 || strings.ContainsAny(key, "$`") {
			unresolved = true
			key = strings.ReplaceAll(key, string(rune(shellUnresolvedMark)), "")
		}
		out = append(out, redirTarget{value: key, raw: "mapfile[" + key + "]", unresolved: unresolved})
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind != tokWord || !strings.Contains(t.raw, "mapfile") {
			continue
		}
		// ${mapfile[KEY]=x}, ${mapfile[KEY]:=x}, ${mapfile[KEY]::=x}.
		for raw := t.raw; ; {
			k := strings.Index(raw, "${mapfile[")
			if k < 0 {
				break
			}
			raw = raw[k+len("${mapfile["):]
			end := strings.IndexByte(raw, ']')
			if end < 0 {
				break
			}
			after := raw[end+1:]
			if strings.HasPrefix(after, "=") || strings.HasPrefix(after, ":=") || strings.HasPrefix(after, "::=") {
				add(zshDequote(raw[:end]), false)
			}
			raw = after
		}
		// mapfile[KEY]=x and mapfile[KEY]+=x, as a word of its own.
		if strings.HasPrefix(t.marked, "mapfile[") {
			rest := t.marked[len("mapfile["):]
			if end := strings.IndexByte(rest, ']'); end >= 0 {
				after := rest[end+1:]
				if strings.HasPrefix(after, "=") || strings.HasPrefix(after, "+=") {
					add(rest[:end], false)
				}
			}
		}
		// mapfile=(...) and mapfile+=(...): every key in the list.
		if (t.marked == "mapfile=" || t.marked == "mapfile+=") && i+1 < len(toks) && toks[i+1].kind == tokSep && toks[i+1].value == "(" {
			for j := i + 2; j < len(toks) && !(toks[j].kind == tokSep && toks[j].value == ")"); j++ {
				w := toks[j]
				if w.kind != tokWord {
					continue
				}
				if strings.HasPrefix(w.marked, "[") {
					if end := strings.IndexByte(w.marked, ']'); end > 0 {
						add(w.marked[1:end], false)
						continue
					}
				}
				add(w.marked, w.unresolved)
			}
		}
	}
	// An argument of a builtin that assigns or unsets a name: unset
	// 'mapfile[KEY]', printf -v 'mapfile[KEY]' ..., set -A mapfile K V,
	// read -A mapfile.
	for _, seg := range splitShellSegments(toks) {
		words := stripCommandPrefix(commandWords(seg))
		if len(words) < 2 || !mapfileAssigners[words[0].value] {
			continue
		}
		for j, w := range words[1:] {
			switch {
			case strings.HasPrefix(w.marked, "mapfile["):
				if end := strings.IndexByte(w.marked, ']'); end > 0 {
					add(w.marked[len("mapfile["):end], false)
				}
			case w.marked == "mapfile" || strings.HasPrefix(w.marked, "mapfile="):
				if (words[0].value == "print" || words[0].value == "printf") && words[j].value != "-v" {
					// print mapfile prints the word; print -v mapfile assigns.
					continue
				}
				if words[0].value == "set" {
					// set -A mapfile K V ...: the words after the name.
					for _, kv := range words[j+2:] {
						add(kv.marked, kv.unresolved)
					}
					continue
				}
				add("", true)
			}
		}
	}
	return out
}

// mapfileAssigners are the builtins that assign, or remove, a name given
// as an argument.
var mapfileAssigners = map[string]bool{
	"unset": true, "set": true, "read": true, "vared": true, "typeset": true,
	"declare": true, "local": true, "export": true, "readonly": true,
	"private": true, "integer": true, "float": true, "printf": true,
	"print": true, "getopts": true, "zparseopts": true, "sysread": true,
	"zstat": true, "sysopen": true, "zsocket": true, "ztcp": true,
	"strftime": true, "zselect": true, "zsystem": true, "sysseek": true,
	"zcurses": true, "zle": true, "compadd": true,
}
