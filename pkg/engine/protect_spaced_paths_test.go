package engine

import "testing"

// TestViolatesProtectedPaths_SpacedPaths pins the behaviour of a protected
// path that contains a space. Operator paths do contain spaces (a macOS
// "Application Support" directory, a checkout named "cto live"), and two
// failures were claimed for them: that such an entry stops protecting
// anything, and that it collapses the reading of an unresolved variable into
// a fail-closed deny for every command. Neither is allowed to happen, so both
// are pinned here with the same shapes protect_literal_paths_test.go uses.
func TestViolatesProtectedPaths_SpacedPaths(t *testing.T) {
	spaced := []string{"/a space/protected"}
	tests := []struct {
		name    string
		command string
		wantHit bool
	}{
		// The entry protects what it names, space and all.
		{"literal spaced path", `rm "/a space/protected/f"`, true},
		{"unquoted spaced path", `rm /a\ space/protected/f`, true},
		{"spaced path through a parent step", `cp evil.json "/a space/protected/../protected/f"`, true},
		{"directory itself removed", `rm -rf "/a space/protected"`, true},
		{"leading literal assignment into it", `X=/a space; rm "$X/protected/f"`, true},
		{"free name whose written tail reaches it", `rm "$X/protected/f"`, true},
		// The same entry must not make ordinary commands unreadable: a free
		// name with no protected tail is still judged by its tail, not
		// refused. The irreversibility floor decides those, not this check.
		{"free name, no protected tail", `rm "$X"/f`, false},
		{"unrelated literal path", `rm /etc/f`, false},
		{"plain variable echo", `echo $HOME`, false},
		{"scratch directory under the spaced root", `mkdir -p "/a space/other"`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hit, reason := ViolatesProtectedPaths(envCmd("bash", tt.command), spaced)
			if hit != tt.wantHit {
				t.Fatalf("ViolatesProtectedPaths(%q) = %v, want %v (reason=%q)", tt.command, hit, tt.wantHit, reason)
			}
			if hit && reason == "" {
				t.Error("a protected-path violation must name the protected path and the word that reaches it")
			}
			if !hit && reason != "" {
				t.Errorf("no violation, but a reason was returned: %q", reason)
			}
		})
	}
}
