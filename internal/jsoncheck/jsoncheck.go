// Package jsoncheck provides strict JSON structural checks shared by the
// tg hook CLI and tg-proxy HTTP service: bounded nesting depth and recursive
// duplicate object-key rejection (including encoding/json-compatible Unicode
// case-folding on struct-decoded objects).
package jsoncheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultMaxDepth is the fallback maximum JSON container nesting depth when
// Options.MaxDepth is unset (<= 0).
const DefaultMaxDepth = 10000

// Options configures CheckDuplicateKeys.
type Options struct {
	// MaxDepth bounds the maximum number of nested JSON objects/arrays.
	// When <= 0, DefaultMaxDepth is used.
	MaxDepth int

	// FoldCase reports whether an object at the given key path (not inside any
	// JSON array) is decoded into a Go struct and must therefore also reject
	// case-folded duplicate keys matching encoding/json's field-matching rules.
	// path is empty at the top-level object. When nil, only exact duplicate
	// keys are rejected.
	FoldCase func(path []string) bool
}

// ValidateDepth performs a streaming token walk to confirm the JSON in raw
// never nests deeper than maxDepth containers ({ or [). Syntax errors stop the
// walk without error so the caller's json.Unmarshal reports them normally.
func ValidateDepth(raw []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > maxDepth {
					return fmt.Errorf("JSON nesting depth %d exceeds maximum %d", depth, maxDepth)
				}
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// CheckDuplicateKeys walks raw and returns an error if any JSON object at any
// nesting depth holds duplicate keys, or if container nesting exceeds
// opts.MaxDepth (defaulting to DefaultMaxDepth). Objects for which
// opts.FoldCase(path) returns true also reject keys that fold to the same
// identifier under encoding/json's struct-field matching rules.
func CheckDuplicateKeys(raw []byte, opts Options) error {
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return walkJSON(dec, 0, maxDepth, 0, nil, opts.FoldCase)
}

func walkJSON(dec *json.Decoder, depth, maxDepth, arrayDepth int, path []string, foldFn func([]string) bool) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	nextDepth := depth + 1
	if nextDepth > maxDepth {
		return fmt.Errorf("JSON nesting depth %d exceeds maximum %d", nextDepth, maxDepth)
	}
	switch delim {
	case '[':
		for dec.More() {
			if err := walkJSON(dec, nextDepth, maxDepth, arrayDepth+1, path, foldFn); err != nil {
				return err
			}
		}
	case '{':
		seen := make(map[string]bool)
		foldCase := arrayDepth == 0 && foldFn != nil && foldFn(path)
		var folded map[string]string
		if foldCase {
			folded = make(map[string]string)
		}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("unexpected object key token %T", keyTok)
			}
			if seen[key] {
				return fmt.Errorf("the key %q two times in one object", key)
			}
			seen[key] = true
			if foldCase {
				f := FoldKey(key)
				if other, dup := folded[f]; dup {
					return fmt.Errorf("the keys %q and %q, which are read as one field", other, key)
				}
				folded[f] = key
			}
			childPath := path
			if arrayDepth == 0 && foldFn != nil {
				childPath = append(path, key)
			}
			if err := walkJSON(dec, nextDepth, maxDepth, arrayDepth, childPath, foldFn); err != nil {
				return err
			}
		}
	}
	// Consume closing delimiter.
	_, err = dec.Token()
	return err
}

// FoldKey folds a JSON object key the way encoding/json compares a key with a
// Go struct field name: ASCII letters in upper case, and every other letter as
// the smallest rune of its Unicode simple-fold orbit (e.g. Kelvin sign K folds
// to "K", long s folds to "S").
func FoldKey(key string) string {
	var b strings.Builder
	for _, r := range key {
		if r < utf8.RuneSelf {
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
			continue
		}
		for {
			r2 := unicode.SimpleFold(r)
			if r2 <= r {
				r = r2
				break
			}
			r = r2
		}
		b.WriteRune(r)
	}
	return b.String()
}
