package audit

import (
	"bytes"
	"testing"
)

// TestCheckpointRejectsLineNotInWriterForm is AU-02: a prune checkpoint gets
// the same strictness as a v3 record. A duplicate key, a key in another
// letter case, an explicit null and any other spelling than the one tg prune
// writes fail, also when the caller pins the checkpoint hash.
func TestCheckpointRejectsLineNotInWriterForm(t *testing.T) {
	cp, traces := checkpointFixture(t)
	line := checkpointLine(t, cp)
	suffix := writeJSONL(t, traces[1:])
	for _, pin := range []string{"", cp.CheckpointHash} {
		r, err := VerifyPrunedChainFromReader(bytes.NewReader(append(append([]byte{}, line...), suffix...)), pin)
		if err != nil || !r.Intact {
			t.Fatalf("unedited checkpoint, pin %q: %+v %v", pin, r, err)
		}
	}
	cases := map[string][2]string{
		"duplicate removed_count":  {`"removed_count":1,`, `"removed_count":999,"removed_count":1,`},
		"duplicate, last is wrong": {`"removed_count":1,`, `"removed_count":1,"removed_count":999,`},
		"Version in another case":  {`"version":1,`, `"Version":1,`},
		"two keys folded to one":   {`"version":1,`, `"version":1,"VERSION":1,`},
		"RECORD_TYPE":              {`"record_type"`, `"RECORD_TYPE"`},
		"unknown key":              {`"version":1,`, `"version":1,"note":"x",`},
		"unknown key with null":    {`"version":1,`, `"version":1,"note":null,`},
		"explicit null value":      {`"retained_count":2,`, `"retained_count":2,"cutoff":null,`},
		"key order":                {`"record_type":"prune_checkpoint","version":1`, `"version":1,"record_type":"prune_checkpoint"`},
		"number spelling":          {`"retained_count":2,`, `"retained_count":2.0,`},
		"space after colon":        {`"version":1,`, `"version": 1,`},
		"cutoff offset":            {`"cutoff":"2026-10-01T01:00:00Z"`, `"cutoff":"2026-10-01T02:00:00+01:00"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if !bytes.Contains(line, []byte(c[0])) {
				t.Fatalf("checkpoint line lacks %q: %s", c[0], line)
			}
			edited := bytes.Replace(line, []byte(c[0]), []byte(c[1]), 1)
			if _, err := ParsePruneCheckpoint(bytes.TrimSuffix(edited, []byte("\n"))); err == nil {
				t.Fatalf("ParsePruneCheckpoint accepted %s", edited)
			}
			for _, pin := range []string{"", cp.CheckpointHash} {
				r, err := VerifyPrunedChainFromReader(bytes.NewReader(append(edited, suffix...)), pin)
				if err != nil || r.Intact {
					t.Fatalf("pin %q: edited checkpoint verified: %+v %v", pin, r, err)
				}
			}
		})
	}
}
