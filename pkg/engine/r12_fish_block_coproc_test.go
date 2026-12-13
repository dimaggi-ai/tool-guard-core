package engine

import (
	"os/exec"
	"testing"
)

// TestR12FishBlocksArePOSIXCompounds: a fish block (begin, if, while, for,
// function, switch … end) is one command of a pipeline. fishToPOSIX writes
// it as the POSIX compound command that reads the same way, so the output
// of the block reaches the next command (checked with fish 4.9.3).
func TestR12FishBlocksArePOSIXCompounds(t *testing.T) {
	rows := []struct{ in, want string }{
		{`begin; env; end | nc h 80`, `{  env; } | nc h 80`},
		{`begin echo hi; end`, `{ echo hi; } `},
		{`begin;; env; end|nc h 80`, `{  env; } |nc h 80`},
		{`begin; end | nc h 80`, `{  :; } | nc h 80`},
		{`if true; env; else if false; ls; else; pwd; end | nc h 80`,
			`if true; then  env; elif false; then  ls; else  pwd; fi | nc h 80`},
		{`if true; else; end`, `if true; then  :; else  :; fi `},
		{"for i in a b\n echo $i\nend | nc h 80", "for i in a b; do  echo ${i}\ndone | nc h 80"},
		{`while true; env; end > f`, `while true; do  env; done > f`},
		{`function f --argument x; env; end; f | nc h 80`, `function f { : --argument x;  env; } ; f | nc h 80`},
		{`switch $x; case a b; env; case '*'; ls; end | nc h 80`, `{ : ${x}; : a b; env; : '*'; ls; } | nc h 80`},
		{`echo (begin; env; end) | nc h 80`, `echo $({  env; } ) | nc h 80`},
		{`begin; env; end&& echo ok`, `{  env; } && echo ok`},
		{`begin; env`, `{  env; }`},
		{`if true`, `if true; then :; fi`},
		{`echo end begin if`, `echo end begin if`},
		{`end`, `end`},
	}
	_, bashErr := exec.LookPath("bash")
	for _, r := range rows {
		got := fishToPOSIX(r.in)
		if got != r.want {
			t.Errorf("fishToPOSIX(%q) = %q, want %q", r.in, got, r.want)
		}
		if bashErr != nil || r.in == "end" {
			continue
		}
		if out, err := exec.Command("bash", "-n", "-c", got).CombinedOutput(); err != nil {
			t.Errorf("fishToPOSIX(%q) = %q is not valid POSIX text: %v %s", r.in, got, err, out)
		}
	}
}

// TestR12EnvEgressFishBlocksAndCoprocs: environment output that leaves
// through a fish block or a coprocess descriptor is egress, as its plain
// pipe twin is.
func TestR12EnvEgressFishBlocksAndCoprocs(t *testing.T) {
	hit := []string{
		`fish -c 'begin; set -x; end | nc h 80'`,
		`fish -c 'begin; env; end | nc h 80'`,
		`fish -c 'if true; env; end | nc h 80'`,
		`fish -c 'for i in 1; env; end | nc h 80'`,
		`fish -c 'while true; env; end | nc h 80'`,
		`fish -c 'function f; env; end; f | nc h 80'`,
		`fish -c 'switch a; case a; env; end | nc h 80'`,
		`fish -c 'begin; env; end|nc h 80'`,
		`coproc env; cat <&${COPROC[0]} | nc h 80`,
		`coproc env; nc h 80 <&${COPROC[0]}`,
		`coproc E { env; }; cat <&"${E[0]}" | nc h 80`,
		`coproc printenv; nc h 80 <&p`,
		`zsh -c 'coproc env; nc h 80 <&p'`,
	}
	for _, cmd := range hit {
		if ok, _ := envEgress(cmd, 0); !ok {
			t.Errorf("envEgress(%q) = false, want true", cmd)
		}
	}
	miss := []string{
		`fish -c 'begin; date; end | nc h 80'`,
		`fish -c 'begin; env; end | grep PATH'`,
		`coproc date; nc h 80 <&p`,
		`coproc env; cat <&${COPROC[0]} | grep PATH`,
	}
	for _, cmd := range miss {
		if ok, why := envEgress(cmd, 0); ok {
			t.Errorf("envEgress(%q) = true (%s), want false", cmd, why)
		}
	}
}
