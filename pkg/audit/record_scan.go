package audit

import (
	"encoding/json"
	"slices"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// The verifier reads every record of the log each time the hook appends
// one, so the cost of reading a record is paid once per record per call.
// Reading a trace record the plain way parses its line four times:
// IsPruneCheckpoint, checkDuplicateKeys, a decode of the top-level keys and
// the decode of the trace. recordScanner does the work of the first three in
// one pass over the bytes, and is used only for a line it can prove those
// three accept. The line must be one JSON object that encoding/json decodes
// into a trace, every key at every depth plain ASCII with no escape, no key
// repeated in an object, no two keys of an object outside context_snapshot
// equal when ASCII case is ignored, and no top-level key that reads as
// record_type when case, underscores and dashes are ignored. For any other
// line the scanner gives no answer and the verifier reads the line the plain
// way, so a line that fails fails with the same report as before.

// fastRecordScan turns the one-pass reading on. Tests turn it off to compare
// the reports of both ways.
var fastRecordScan = true

// maxScanDepth is the nesting the one-pass reading follows. A deeper line is
// read the plain way, which has its own limit.
const maxScanDepth = 256

// recordScanner reads trace record lines. It keeps its buffers between
// lines; it is not safe for concurrent use.
type recordScanner struct {
	b       []byte
	i       int
	keys    []*keySet
	upper   []byte
	present []string
}

// keySet is the keys of one object read so far.
type keySet struct {
	buf  []byte
	ends []int
	m    map[string]struct{}
}

// keySetLinear is the number of keys a keySet compares one by one before it
// keeps them in a map.
const keySetLinear = 64

func (k *keySet) reset() {
	k.buf, k.ends = k.buf[:0], k.ends[:0]
	clear(k.m)
}

// add adds key and reports whether it was new.
func (k *keySet) add(key []byte) bool {
	if len(k.ends) < keySetLinear {
		start := 0
		for _, end := range k.ends {
			if string(k.buf[start:end]) == string(key) {
				return false
			}
			start = end
		}
		k.buf = append(k.buf, key...)
		k.ends = append(k.ends, len(k.buf))
		return true
	}
	if len(k.m) == 0 {
		if k.m == nil {
			k.m = map[string]struct{}{}
		}
		start := 0
		for _, end := range k.ends {
			k.m[string(k.buf[start:end])] = struct{}{}
			start = end
		}
	}
	if _, dup := k.m[string(key)]; dup {
		return false
	}
	k.m[string(key)] = struct{}{}
	return true
}

// decode returns the trace and the keys of a line the scanner can prove
// ordinary, with ok. For any other line ok is false and the line must be
// read the plain way.
func (s *recordScanner) decode(raw []byte) (domain.DecisionTrace, recordFields, bool) {
	var t domain.DecisionTrace
	if !fastRecordScan || !s.scan(raw) {
		return t, recordFields{}, false
	}
	// The scan checked the keys, not that the line is valid JSON: the
	// decode does. A line it rejects is read the plain way, which reports
	// it as before.
	if err := json.Unmarshal(raw, &t); err != nil {
		return domain.DecisionTrace{}, recordFields{}, false
	}
	var fields recordFields
	if len(s.present) > 0 {
		fields.present = slices.Clone(s.present)
	}
	return t, fields, true
}

// scan reports whether the keys of raw are ordinary, and sets s.present to
// the sorted top-level keys whose value is not null.
func (s *recordScanner) scan(raw []byte) bool {
	s.b, s.i = raw, 0
	s.present = s.present[:0]
	s.space()
	if s.i >= len(s.b) || s.b[s.i] != '{' {
		return false
	}
	if !s.object(0, true) {
		return false
	}
	s.space()
	if s.i != len(s.b) {
		return false
	}
	slices.Sort(s.present)
	return true
}

func (s *recordScanner) space() {
	for s.i < len(s.b) {
		switch s.b[s.i] {
		case ' ', '\t', '\n', '\r':
			s.i++
		default:
			return
		}
	}
}

// value reads one value. fold is whether the keys of its objects must also
// differ when ASCII case is ignored.
func (s *recordScanner) value(depth int, fold bool) bool {
	s.space()
	if s.i >= len(s.b) {
		return false
	}
	switch c := s.b[s.i]; {
	case c == '{':
		return s.object(depth, fold)
	case c == '[':
		if depth >= maxScanDepth {
			return false
		}
		s.i++
		s.space()
		if s.i < len(s.b) && s.b[s.i] == ']' {
			s.i++
			return true
		}
		for {
			if !s.value(depth+1, fold) {
				return false
			}
			s.space()
			if s.i >= len(s.b) {
				return false
			}
			switch s.b[s.i] {
			case ',':
				s.i++
			case ']':
				s.i++
				return true
			default:
				return false
			}
		}
	case c == '"':
		_, _, ok := s.str()
		return ok
	case c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z':
		// A number or a literal: the decode checks its spelling.
		for s.i < len(s.b) {
			c := s.b[s.i]
			if c == '-' || c == '+' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				s.i++
				continue
			}
			break
		}
		return true
	default:
		return false
	}
}

// str reads a string and returns its bytes between the quotes. plain is
// false when it has an escape; ok is false when it does not end.
func (s *recordScanner) str() (body []byte, plain, ok bool) {
	s.i++
	start := s.i
	plain = true
	for s.i < len(s.b) {
		switch s.b[s.i] {
		case '"':
			body = s.b[start:s.i]
			s.i++
			return body, plain, true
		case '\\':
			plain = false
			s.i += 2
		default:
			s.i++
		}
	}
	return nil, false, false
}

// object reads one object. At depth 0 it records the top-level keys.
func (s *recordScanner) object(depth int, fold bool) bool {
	if depth >= maxScanDepth {
		return false
	}
	s.i++
	for len(s.keys) <= depth {
		s.keys = append(s.keys, &keySet{})
	}
	seen := s.keys[depth]
	seen.reset()
	s.space()
	if s.i < len(s.b) && s.b[s.i] == '}' {
		s.i++
		return true
	}
	for {
		s.space()
		if s.i >= len(s.b) || s.b[s.i] != '"' {
			return false
		}
		key, plain, ok := s.str()
		if !plain || !ok {
			return false
		}
		for _, c := range key {
			if c < 0x20 || c >= 0x80 {
				return false
			}
		}
		// Exact keys inside context_snapshot, ASCII-folded keys elsewhere:
		// each must be new in its object.
		k := key
		if fold {
			s.upper = append(s.upper[:0], key...)
			for j, c := range s.upper {
				if 'a' <= c && c <= 'z' {
					s.upper[j] = c - ('a' - 'A')
				}
			}
			k = s.upper
		}
		if !seen.add(k) {
			return false
		}
		childFold := fold
		s.space()
		if s.i >= len(s.b) || s.b[s.i] != ':' {
			return false
		}
		s.i++
		s.space()
		if depth == 0 {
			if isRecordTypeKey(key) {
				return false
			}
			if s.i < len(s.b) && s.b[s.i] != 'n' {
				s.present = append(s.present, string(key))
			}
			childFold = fold && string(key) != "context_snapshot"
		}
		if !s.value(depth+1, childFold) {
			return false
		}
		s.space()
		if s.i >= len(s.b) {
			return false
		}
		switch s.b[s.i] {
		case ',':
			s.i++
		case '}':
			s.i++
			return true
		default:
			return false
		}
	}
}

// isRecordTypeKey reports whether an ASCII key is record_type when case,
// underscores and dashes are ignored.
func isRecordTypeKey(key []byte) bool {
	const want = "recordtype"
	n := 0
	for _, c := range key {
		if c == '_' || c == '-' {
			continue
		}
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if n >= len(want) || c != want[n] {
			return false
		}
		n++
	}
	return n == len(want)
}
