package engine

import "testing"

func TestViolatesProtectedPaths_UnresolvedShellPaths(t *testing.T) {
	tests := []struct {
		name    string
		command string
		wantHit bool
	}{
		// A leading literal assignment is read (leadingAssignReadings): the
		// command names /etc/passwd, which is outside the prefix. Every
		// other assignment form below still fails closed.
		{"assignment before list", "X=/etc; rm $X/passwd", false},
		{"assignment before list, protected value", "X=/protected; rm $X/f", true},
		{"assignment before list, protected rest", "X=/etc; rm $X/protected/f", true},
		{"assignment before list, changed later", "X=/etc; X=/protected; rm $X/f", true},
		{"assignment after a command", "true; X=/etc; rm $X/passwd", true},
		{"assignment before command", "X=/etc rm $X/passwd", true},
		{"export before list", "export X=/etc; rm $X/f", true},
		{"assignment in subshell", "(X=/etc; rm $X/f)", true},
		// A free name with no protected tail is not a floor hit: the value the
		// shell starts with is not shown, and nothing in the text can reach
		// /protected. The command is still stopped, by the irreversibility floor
		// (rule-recoverable-risk-escalate escalates rm with an unresolved target);
		// cmd/tg/testdata/guard_false_positive_corpus.json asserts it is never
		// auto-allowed. The two cases above, where the assignment is a literal
		// protected value or the tail names the protected path, stay hits.
		{"quoted variable concatenation", `rm "$X"/f`, false},
		{"parameter default", "rm ${X:-/etc}/f", true},
		{"command substitution", "rm $(echo /etc)/f", true},
		{"safe echo variable", "echo $HOME", false},
		{"literal protected path", "rm /protected/f", true},
		{"quoted literal protected path", `rm "/protected/f"`, true},
		{"literal unprotected path", "rm /etc/f", false},
		{"quoted literal unprotected path", `rm "/etc/f"`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// /etc is deliberately outside this prefix: expansions must fail
			// closed without executing shell text, and without evaluating
			// an assignment other than a leading literal one.
			hit, reason := ViolatesProtectedPaths(envCmd("bash", tt.command), []string{"/protected"})
			if hit != tt.wantHit {
				t.Fatalf("ViolatesProtectedPaths(%q) = %v, want %v (reason=%q)", tt.command, hit, tt.wantHit, reason)
			}
			if hit && reason == "" {
				t.Error("protected-path violation must include a reason")
			}
			if !hit && reason != "" {
				t.Errorf("allowed command returned a violation reason: %q", reason)
			}
		})
	}
}
