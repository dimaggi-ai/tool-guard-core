package engine

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// callRisk is the risk string and reason the irreversibility floor sees for a
// shell command run in cwd.
func callRisk(t *testing.T, cmd, cwd string) (string, string) {
	t.Helper()
	params, err := json.Marshal(map[string]string{"command": cmd})
	if err != nil {
		t.Fatal(err)
	}
	env := domain.ActionEnvelope{ToolName: "Bash", Parameters: params}
	return ReversibilityRisk(env, ClassifyReversibility(env), cwd)
}

// TestPackageInstallSpellingsCarryInstallRisk. A package install unpacks
// third-party code and runs that code's own install scripts. `npm install`
// carried that risk and was escalated; `npm ci` and `npm i` carried none at
// all, because "ci" and "i" are not words the generic verb table knows. The
// spelling an agent reaches for in a scripted run was therefore the one with
// no review, while its slower twin was interrupted.
func TestPackageInstallSpellingsCarryInstallRisk(t *testing.T) {
	cwd := "/home/u/workspace/proj"
	for _, cmd := range []string{
		"npm ci", "npm i", "npm install", "npm link",
		"pnpm ci", "pnpm i", "yarn install", "bun i",
	} {
		risk, why := callRisk(t, cmd, cwd)
		if !strings.Contains(risk, RiskWrite) || !strings.Contains(why, "install scripts") {
			t.Errorf("%q: risk=%q why=%q, want the package-install write risk", cmd, risk, why)
		}
	}
	// Not installs: a script, a read, an unrelated program whose argument
	// happens to be spelled like an install verb.
	for _, cmd := range []string{
		"npm run build", "npm test", "npm ls", "git ci -m msg",
		"cargo build", "go mod download", "pip list",
	} {
		risk, why := callRisk(t, cmd, cwd)
		if strings.Contains(why, "install scripts") {
			t.Errorf("%q: risk=%q why=%q, must not carry the package-install risk", cmd, risk, why)
		}
	}
}

// TestCrontabCarriesItsOwnRisk. `crontab -` was the one persistence write in
// the same class that carried no risk at all: the command names no path, so
// the path rules never saw it, and its effect is to replace what runs later on
// the machine. Listing is a read and stays allowed.
func TestCrontabCarriesItsOwnRisk(t *testing.T) {
	cwd := "/home/u/workspace/proj"
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"crontab -", RiskWrite},
		{"crontab schedule.txt", RiskWrite},
		{"crontab -e", RiskWrite},
		{"crontab -r", RiskDelete},
		{"crontab -l", RiskNone},
	} {
		risk, why := callRisk(t, tc.cmd, cwd)
		if tc.want == RiskNone {
			if risk != RiskNone {
				t.Errorf("%q: risk=%q why=%q, want none", tc.cmd, risk, why)
			}
			continue
		}
		if !strings.Contains(risk, tc.want) {
			t.Errorf("%q: risk=%q why=%q, want %s", tc.cmd, risk, why, tc.want)
		}
	}
}

// TestScratchDirHonoursTmpEnv. The scratch directories are exempt from the
// "outside the working directory" risk: a session writes build debris there
// constantly. The fixed list covers /tmp and /var/tmp; on macOS, and in any
// container that sets TMPDIR, the scratch directory is somewhere else
// entirely (on macOS /var/folders/.../T/, where mktemp writes), so TMPDIR is
// part of the list. Both directions are checked, so the claim is about TMPDIR
// and not about the path.
func TestScratchDirHonoursTmpEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TMPDIR and these /var/folders paths are Unix; Windows names its scratch directory in TEMP")
	}
	const target = "/var/folders/zz/xyz/T/build.log"
	cwd := "/Users/u/workspace/proj"

	t.Setenv("TMPDIR", "/var/folders/zz/xyz/T")
	if risk, why := callRisk(t, "cp x "+target, cwd); strings.Contains(risk, RiskOutsideWorkdir) {
		t.Errorf("with TMPDIR set the scratch write was still outside: risk=%q why=%q", risk, why)
	}

	t.Setenv("TMPDIR", "")
	risk, why := callRisk(t, "cp x "+target, cwd)
	if !strings.Contains(risk, RiskOutsideWorkdir) {
		t.Errorf("with TMPDIR unset the same write must be outside the workspace: risk=%q why=%q", risk, why)
	}
}
