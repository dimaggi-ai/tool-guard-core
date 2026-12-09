package engine

import (
	"fmt"
	"reflect"
	"sync"
	"testing"
)

// The scan functions share compiled rule tables that are built on first use.
// Many goroutines calling them at once get the results of a call made alone.
// Run with -race.
func TestPubThreadEngineConcurrent(t *testing.T) {
	key := "ghp_" + "0123456789abcdefghijABCDEFGHIJ012345"
	type in struct{ path, content string }
	inputs := []in{
		{"a.txt", "token = " + key + "\n"},
		{"b.txt", "nothing here\n"},
		{"go.sum", "token = " + key + "\n"},
		{"img.png", "\x00\x01" + key + "\n"},
		{"vendor/x.go", key + "\n"},
		{"deep/dir/conf.yaml", "a: 1\nb: " + key + "\n"},
	}
	cmds := []string{
		"git add -A", `FOO="1" git -C repo commit -a -m x`, "cd a && { git push origin main; }",
		"gh release -R o/r upload v1 a.bin 'b.zip#L'", "if x; then git add $F; fi", "env -C d git add .",
	}
	const workers = 32
	type result struct {
		findings [][]PublishFinding
		skipped  []bool
		skips    []bool
		steps    []PublishCommand
	}
	run := func() result {
		var r result
		for _, i := range inputs {
			f, s := ScanPublishFile(i.path, i.content)
			r.findings = append(r.findings, f)
			r.skipped = append(r.skipped, s)
			r.skips = append(r.skips, PublishSkip(i.path, []byte(i.content)))
		}
		for _, c := range cmds {
			r.steps = append(r.steps, ReadPublishCommand(c))
		}
		return r
	}
	results := make([]result, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for n := 0; n < 20; n++ {
				results[w] = run()
			}
		}()
	}
	close(start)
	wg.Wait()
	want := run()
	if len(want.findings[0]) == 0 || len(want.findings[1]) != 0 {
		t.Fatalf("serial findings = %+v", want.findings)
	}
	for w, got := range results {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("worker %d: %s", w, fmt.Sprintf("got %+v\nwant %+v", got, want))
		}
	}
}
