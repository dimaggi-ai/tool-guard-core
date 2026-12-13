package engine

import (
	"slices"
	"testing"
)

// TestPublishPushSettings: --follow-tags and the git -c settings that
// change what git push sends are read into the step.
func TestPublishPushSettings(t *testing.T) {
	for _, c := range []struct {
		cmd    string
		follow bool
		ro     []string
	}{
		{"git push origin main", false, nil},
		{"git push --follow-tags origin main", true, nil},
		{"git -c push.followTags=true push origin main", true, nil},
		{"git -c PUSH.FOLLOWTAGS push", true, nil},
		{"git -c push.default=matching push", false, []string{"--branches"}},
		{"git -c push.default=Matching push", false, []string{"--branches"}},
		{"git -c remote.origin.push=refs/heads/x push origin", false, []string{"--branches", "--tags"}},
		// Values that send no more than a push without the setting.
		{"git -c push.default=current push", false, nil},
		{"git -c push.default=simple push", false, nil},
		{"git -c push.followTags=false push", false, nil},
		{"git -c push.followTags= push", false, nil},
		{"git -c push.followTags=off push", false, nil},
		{"git -c push.followTags=0 push", false, nil},
		{"git -c push.followTags=yes push", true, nil},
		{"git -c push.followTags=2 push", true, nil},
		// A value git does not read as a boolean.
		{"git -c push.followTags=maybe push", true, nil},
		// --config-env takes the value from the environment.
		{"git --config-env push.followTags=V push", true, nil},
		{"git --config-env=push.default=V push", false, []string{"--branches"}},
		// A refspec on the command line: the settings do not apply.
		{"git -c push.default=matching push origin main", false, nil},
		{"git -c push.default=matching push --tags", false, []string{"--tags"}},
		// A setting built from a variable may be any of them.
		{`git -c "$S" push`, true, []string{"--branches", "--tags"}},
		{"git -c user.name=me push", false, nil},
		// A refspec pattern sends every ref it matches.
		{"git push origin 'refs/heads/*:refs/heads/*'", false, []string{"--branches"}},
		{"git push origin '+refs/tags/v*:refs/tags/v*'", false, []string{"--tags"}},
		{"git push origin '*:*'", false, []string{"--all"}},
		{"git -c push.default=matching push origin 'refs/heads/*'", false, []string{"--branches"}},
		// Not a push: nothing to widen.
		{"git -c push.default=matching -c push.followTags=true commit -m x", false, nil},
	} {
		steps := ReadPublishCommand(c.cmd).Steps
		if len(steps) != 1 {
			t.Errorf("%q: %d steps, want 1", c.cmd, len(steps))
			continue
		}
		st := steps[0]
		if st.FollowTags != c.follow {
			t.Errorf("%q: FollowTags = %v, want %v", c.cmd, st.FollowTags, c.follow)
		}
		if !slices.Equal(st.RevOptions, c.ro) {
			t.Errorf("%q: RevOptions = %q, want %q", c.cmd, st.RevOptions, c.ro)
		}
	}
}
