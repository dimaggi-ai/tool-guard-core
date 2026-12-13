package audit

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// scanEdits change one record line in the ways a log can be damaged or
// forged: repeated keys in any case, record_type in any spelling, escaped
// and non-ASCII keys, nulls, broken JSON, invalid UTF-8, deep nesting,
// framing whitespace and data after the record.
var scanEdits = map[string]func([]byte) []byte{
	"none": func(l []byte) []byte { return l },
	"same key first": func(l []byte) []byte {
		return append([]byte(`{"decision":"allowed",`), l[1:]...)
	},
	"same key last": func(l []byte) []byte {
		return append(l[:len(l)-1:len(l)-1], `,"decision":"allowed"}`...)
	},
	"key in upper case":   func(l []byte) []byte { return append([]byte(`{"DECISION":"allowed",`), l[1:]...) },
	"key with long s":     func(l []byte) []byte { return append([]byte(`{"deciſion":"allowed",`), l[1:]...) },
	"key with kelvin":     func(l []byte) []byte { return append([]byte(`{"agent_to`+"\u212a"+`ens_in":5,`), l[1:]...) },
	"escaped key":         func(l []byte) []byte { return bytes.Replace(l, []byte(`"decision"`), []byte(`"d\u0065cision"`), 1) },
	"escaped quote key":   func(l []byte) []byte { return append([]byte(`{"a\"b":1,`), l[1:]...) },
	"control byte in key": func(l []byte) []byte { return append([]byte("{\"a\x01\":1,"), l[1:]...) },
	"nested key twice": func(l []byte) []byte {
		return bytes.Replace(l, []byte(`"effect":"deny"`), []byte(`"effect":"allow","effect":"deny"`), 1)
	},
	"nested key in other case": func(l []byte) []byte {
		return bytes.Replace(l, []byte(`"effect":"deny"`), []byte(`"Effect":"allow","effect":"deny"`), 1)
	},
	"snapshot key twice": func(l []byte) []byte {
		return bytes.Replace(l, []byte(`"customer_tier":"basic"`), []byte(`"customer_tier":"gold","customer_tier":"basic"`), 1)
	},
	"snapshot key in other case": func(l []byte) []byte {
		return bytes.Replace(l, []byte(`"customer_tier":"basic"`), []byte(`"Customer_Tier":"gold","customer_tier":"basic"`), 1)
	},
	"record_type":         func(l []byte) []byte { return append([]byte(`{"record_type":"prune_checkpoint",`), l[1:]...) },
	"record_type other":   func(l []byte) []byte { return append([]byte(`{"record_type":"trace",`), l[1:]...) },
	"record_type upper":   func(l []byte) []byte { return append([]byte(`{"RECORD_TYPE":"prune_checkpoint",`), l[1:]...) },
	"recordtype":          func(l []byte) []byte { return append([]byte(`{"recordType":"prune_checkpoint",`), l[1:]...) },
	"record-type null":    func(l []byte) []byte { return append([]byte(`{"record-type":null,`), l[1:]...) },
	"record_type escaped": func(l []byte) []byte { return append([]byte(`{"record\u005ftype":"prune_checkpoint",`), l[1:]...) },
	"nested record_type": func(l []byte) []byte {
		return bytes.Replace(l, []byte(`"effect":"deny"`), []byte(`"record_type":"prune_checkpoint","effect":"deny"`), 1)
	},
	"null field":             func(l []byte) []byte { return append([]byte(`{"escalated_to":null,`), l[1:]...) },
	"unknown null field":     func(l []byte) []byte { return append([]byte(`{"approved_by":null,`), l[1:]...) },
	"unknown field":          func(l []byte) []byte { return append([]byte(`{"approved_by":"admin",`), l[1:]...) },
	"empty object":           func(l []byte) []byte { return []byte(`{}`) },
	"array":                  func(l []byte) []byte { return []byte(`[]`) },
	"string":                 func(l []byte) []byte { return []byte(`"x"`) },
	"number":                 func(l []byte) []byte { return []byte(`1e3`) },
	"truncated":              func(l []byte) []byte { return l[:len(l)-20] },
	"missing close":          func(l []byte) []byte { return l[:len(l)-1] },
	"trailing data":          func(l []byte) []byte { return append(l[:len(l):len(l)], `{}`...) },
	"trailing comma":         func(l []byte) []byte { return append(l[:len(l)-1:len(l)-1], `,}`...) },
	"missing value":          func(l []byte) []byte { return append([]byte(`{"a":,`), l[1:]...) },
	"missing colon":          func(l []byte) []byte { return append([]byte(`{"a" 1,`), l[1:]...) },
	"bad literal":            func(l []byte) []byte { return append([]byte(`{"a":tru,`), l[1:]...) },
	"bad number":             func(l []byte) []byte { return append([]byte(`{"a":01,`), l[1:]...) },
	"number forms":           func(l []byte) []byte { return append([]byte(`{"a":[-0,1.5e-3,2E+2,true,false,null],`), l[1:]...) },
	"control byte in string": func(l []byte) []byte { return bytes.Replace(l, []byte(`"rule one"`), []byte("\"rule\x01one\""), 1) },
	"invalid UTF-8 in value": func(l []byte) []byte { return bytes.Replace(l, []byte(`"rule one"`), []byte("\"rule\xffone\""), 1) },
	"invalid UTF-8 in key":   func(l []byte) []byte { return append([]byte("{\"a\xff\":1,"), l[1:]...) },
	"bad escape":             func(l []byte) []byte { return bytes.Replace(l, []byte(`"rule one"`), []byte(`"rule\qone"`), 1) },
	"escapes in value":       func(l []byte) []byte { return bytes.Replace(l, []byte(`"rule one"`), []byte(`"rule\u0020one\"\\"`), 1) },
	"space framing":          func(l []byte) []byte { return append(append([]byte(" \t"), l...), ' ', '\r') },
	"space inside":           func(l []byte) []byte { return bytes.Replace(l, []byte(`":`), []byte(`" : `), -1) },
	"deep snapshot": func(l []byte) []byte {
		deep := strings.Repeat(`{"a":`, 300) + "1" + strings.Repeat("}", 300)
		return bytes.Replace(l, []byte(`"customer_tier":"basic"`), []byte(`"customer_tier":`+deep), 1)
	},
	"deep array": func(l []byte) []byte {
		return append([]byte(`{"a":`+strings.Repeat("[", 300)+strings.Repeat("]", 300)+`,`), l[1:]...)
	},
	"many keys": func(l []byte) []byte {
		var b strings.Builder
		b.WriteString(`{"x":{`)
		for i := 0; i < 200; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"k` + strings.Repeat("a", i%7) + string(rune('a'+i%26)) + strings.Repeat("z", i/26) + `":1`)
		}
		b.WriteString(`},`)
		return append([]byte(b.String()), l[1:]...)
	},
	"many keys one repeated in other case": func(l []byte) []byte {
		var b strings.Builder
		b.WriteString(`{"x":{`)
		for i := 0; i < 100; i++ {
			b.WriteString(`"k` + strings.Repeat("z", i) + `":1,`)
		}
		b.WriteString(`"K":2},`)
		return append([]byte(b.String()), l[1:]...)
	},
}

// scanChains are clean chains of every canonical version, with the fields
// a writer can fill.
func scanChains(t *testing.T) map[string][][]byte {
	t.Helper()
	out := map[string][][]byte{}
	for _, v := range []string{"", canonicalTraceVersionV2, canonicalTraceVersionV3} {
		out["v="+v+"/plain"] = fieldsChain(t, v, 3, nil)
		out["v="+v+"/snapshot"] = fieldsChain(t, v, 3, func(tr *domain.DecisionTrace) {
			if v != "" {
				setAllFormerlyUnhashed(tr)
			}
		})
	}
	out["v3/writer form"] = fieldsChain(t, canonicalTraceVersionV3, 3, writerFormFill)
	return out
}

func verifyBothWays(t *testing.T, raw []byte, pinned string, pruned bool) (fast, plain *StreamReport) {
	t.Helper()
	run := func(on bool) *StreamReport {
		fastRecordScan = on
		defer func() { fastRecordScan = true }()
		var rep *StreamReport
		var err error
		if pruned {
			rep, err = VerifyPrunedChainFromReader(bytes.NewReader(raw), pinned)
		} else {
			rep, err = VerifyChainFromReader(bytes.NewReader(raw))
		}
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	return run(true), run(false)
}

// TestRecordScanKeepsVerifyReports checks that the verifier gives the same
// report, field for field, whether it reads records in one pass or the
// plain way, for every edit of every record position of chains of every
// version, pruned chains included.
func TestRecordScanKeepsVerifyReports(t *testing.T) {
	intact := 0
	for cname, lines := range scanChains(t) {
		for ename, edit := range scanEdits {
			for pos := range lines {
				edited := append([][]byte(nil), lines...)
				edited[pos] = edit(append([]byte(nil), lines[pos]...))
				raw := append(bytes.Join(edited, []byte("\n")), '\n')
				fast, plain := verifyBothWays(t, raw, "", false)
				if !reflect.DeepEqual(fast, plain) {
					t.Errorf("%s/%s/record %d:\n one pass %+v\n plain    %+v", cname, ename, pos+1, fast, plain)
				}
				if fast.Intact {
					intact++
				}
			}
		}
	}
	if intact == 0 {
		t.Fatal("no edited chain verified: the comparison covers failures only")
	}
	cp, traces := checkpointFixture(t)
	prefix := checkpointLine(t, cp)
	for ename, edit := range scanEdits {
		for _, pin := range []string{"", cp.CheckpointHash, "sha256:other"} {
			for _, which := range []string{"checkpoint", "record"} {
				var raw []byte
				if which == "checkpoint" {
					raw = append(append(edit(bytes.TrimSuffix(append([]byte(nil), prefix...), []byte("\n"))), '\n'), writeJSONL(t, traces[1:])...)
				} else {
					recs := bytes.Split(bytes.TrimSuffix(writeJSONL(t, traces[1:]), []byte("\n")), []byte("\n"))
					recs[0] = edit(append([]byte(nil), recs[0]...))
					raw = append(append([]byte(nil), prefix...), append(bytes.Join(recs, []byte("\n")), '\n')...)
				}
				for _, pruned := range []bool{true, false} {
					fast, plain := verifyBothWays(t, raw, pin, pruned)
					if !reflect.DeepEqual(fast, plain) {
						t.Errorf("pruned %v pin %q %s %s:\n one pass %+v\n plain    %+v", pruned, pin, which, ename, fast, plain)
					}
				}
			}
		}
	}
}

// checkScanAgreesWithPlainReading is the property the verifier relies on:
// when the scanner decodes a line, IsPruneCheckpoint says it is no
// checkpoint, and decodeTraceRecord decodes it to the same trace and keys.
func checkScanAgreesWithPlainReading(t *testing.T, s *recordScanner, raw []byte) bool {
	t.Helper()
	tr, fields, ok := s.decode(raw)
	if !ok {
		return false
	}
	if cp, err := IsPruneCheckpoint(raw); cp || err != nil {
		t.Fatalf("scanned line is a checkpoint or does not parse: %v %v\n%q", cp, err, raw)
	}
	wantT, wantFields, err := decodeTraceRecord(raw)
	if err != nil {
		t.Fatalf("scanned line fails the plain reading: %v\n%q", err, raw)
	}
	if !reflect.DeepEqual(tr, wantT) || !reflect.DeepEqual(fields, wantFields) {
		t.Fatalf("scanned line decodes differently:\n %+v %v\n %+v %v\n%q", tr, fields, wantT, wantFields, raw)
	}
	return true
}

// TestRecordScanDecodesWhatThePlainReadingDecodes checks the property on
// every edited line, and that the scanner does decode clean records.
func TestRecordScanDecodesWhatThePlainReadingDecodes(t *testing.T) {
	var s recordScanner
	for cname, lines := range scanChains(t) {
		for _, l := range lines {
			if !checkScanAgreesWithPlainReading(t, &s, l) {
				t.Fatalf("%s: a clean record is not scanned: %s", cname, l)
			}
		}
		for ename, edit := range scanEdits {
			edited := edit(append([]byte(nil), lines[1]...))
			if ename != "none" && bytes.Equal(edited, lines[1]) {
				continue
			}
			got := checkScanAgreesWithPlainReading(t, &s, edited)
			switch ename {
			case "none", "space framing", "space inside", "null field", "unknown null field", "unknown field",
				"number forms", "escapes in value", "invalid UTF-8 in value", "nested record_type", "snapshot key in other case",
				"many keys", "empty object":
				if !got {
					t.Errorf("%s/%s: not scanned", cname, ename)
				}
			default:
				if got {
					t.Errorf("%s/%s: scanned", cname, ename)
				}
			}
		}
	}
}

// FuzzRecordScan checks the property on any line.
func FuzzRecordScan(f *testing.F) {
	for _, l := range fieldsChain(f, canonicalTraceVersionV3, 2, writerFormFill) {
		f.Add(l)
		for _, edit := range scanEdits {
			f.Add(edit(append([]byte(nil), l...)))
		}
	}
	var s recordScanner
	f.Fuzz(func(t *testing.T, raw []byte) {
		checkScanAgreesWithPlainReading(t, &s, raw)
	})
}
