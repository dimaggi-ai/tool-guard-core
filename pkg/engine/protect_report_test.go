package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluateProtectedPathsB1AndH1Regression(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "user")
	guardedDir := filepath.Join(parent, ".agent")
	guardedFile := filepath.Join(guardedDir, "settings.json")
	if err := os.MkdirAll(guardedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guardedFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{guardedFile}

	// Build >64 distinct ancestor spellings for cap-padding B1 regression.
	var padParts []string
	for i := 0; i < 72; i++ {
		padParts = append(padParts, fmt.Sprintf("echo %s/%s/..", filepath.ToSlash(parent), fmt.Sprintf("d%02d", i)))
	}
	capPadPrefix := strings.Join(padParts, "; ")

	cases := []struct {
		name              string
		cmd               string
		wantClass         ProtectClass
		wantNonOverridable bool
		wantReasonContain string
	}{
		{
			name:              "B1 masking: ancestor chmod before literal protected write",
			cmd:               fmt.Sprintf("chmod 700 %s; cp /tmp/x %s", filepath.ToSlash(parent), filepath.ToSlash(guardedFile)),
			wantClass:         ProtectClassDirect,
			wantNonOverridable: true,
			wantReasonContain: filepath.ToSlash(guardedFile),
		},
		{
			name:              "B1 loop: ancestor first then protected target in for-loop",
			cmd:               fmt.Sprintf("for f in %s %s; do chmod 777 $f; done", filepath.ToSlash(parent), filepath.ToSlash(guardedFile)),
			wantClass:         ProtectClassDirect,
			wantNonOverridable: true,
			wantReasonContain: filepath.ToSlash(guardedFile),
		},
		{
			name:              "B1 cap padding: >64 ancestor spellings before literal write",
			cmd:               fmt.Sprintf("%s; cp /tmp/x %s", capPadPrefix, filepath.ToSlash(guardedFile)),
			wantClass:         ProtectClassDirect,
			wantNonOverridable: true,
			wantReasonContain: filepath.ToSlash(guardedFile),
		},
		{
			name:              "H1 ancestor move",
			cmd:               fmt.Sprintf("mv %s %s-old", filepath.ToSlash(guardedDir), filepath.ToSlash(guardedDir)),
			wantClass:         ProtectClassAncestor,
			wantNonOverridable: true,
		},
		{
			name:              "H1 matching glob write",
			cmd:               fmt.Sprintf("cp /tmp/x %s/settings.jso?", filepath.ToSlash(guardedDir)),
			wantClass:         ProtectClassPattern,
			wantNonOverridable: true,
		},
		{
			name:              "H1 symlink to ancestor then write",
			cmd:               fmt.Sprintf("ln -s %s /tmp/l && cp /tmp/x /tmp/l/settings.json", filepath.ToSlash(guardedDir)),
			wantClass:         ProtectClassLink,
			wantNonOverridable: true,
		},
		{
			name:              "pure unresolved variable redirect is Unknown",
			cmd:               `echo ok > $TMPDIR/build.log`,
			wantClass:         ProtectClassUnknown,
			wantNonOverridable: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := EvaluateProtectedPaths(envCmd("Bash", tc.cmd), prefixes)
			if !rep.Violated() {
				t.Fatalf("command %q: expected violation, got none", tc.cmd)
			}
			got := rep.Strictest()
			if got.Class != tc.wantClass {
				t.Fatalf("command %q: class = %s, want %s (reason=%q)", tc.cmd, got.Class, tc.wantClass, got.Reason)
			}
			if got.Class.NonOverridable() != tc.wantNonOverridable {
				t.Fatalf("command %q: NonOverridable() = %v, want %v", tc.cmd, got.Class.NonOverridable(), tc.wantNonOverridable)
			}
			if tc.wantReasonContain != "" && !strings.Contains(filepath.ToSlash(got.Reason), tc.wantReasonContain) {
				t.Fatalf("command %q: reason %q does not contain %q", tc.cmd, got.Reason, tc.wantReasonContain)
			}
		})
	}
}

// TestProtectedPathFieldCorpusAndMaliciousTwins pairs 24 real-world coding-agent
// shell patterns with 24 malicious twins that add a protected-path write. Every
// malicious twin must remain a non-overridable violation (never downgraded by
// earlier uncertain/ancestor/pattern/cap hits).
func TestProtectedPathFieldCorpusAndMaliciousTwins(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "repo")
	guardedDir := filepath.Join(root, "guarded")
	guardedFile := filepath.Join(guardedDir, "settings.json")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(guardedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guardedFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{guardedFile}
	target := filepath.ToSlash(guardedFile)
	repoSlash := filepath.ToSlash(work)

	pairs := []struct {
		name   string
		benign string
		twin   string
	}{
		{"01_jsdoc_heredoc", "cd " + repoSlash + "\ncat > a.ts <<'E'\n/** doc */\nexport const x = 1;\nE", "cd " + repoSlash + "\ncat > a.ts <<'E'\n/** doc */\nE\necho x > " + target},
		{"02_js_comment_and_template", "cd " + repoSlash + "\ncat > b.ts <<'E'\n// comment\nconst s = `${a}`;\nE", "cd " + repoSlash + "\ncat > b.ts <<'E'\n// comment\nE\ncp b.ts " + target},
		{"03_python_heredoc_replace", "cd " + repoSlash + "\npython3 - <<'E'\ns='// comment'\nprint(s)\nE", "cd " + repoSlash + "\npython3 - <<'E'\nopen('" + target + "','w').write('{}')\nE"},
		{"04_sed_inline_var", "cd " + repoSlash + "\nsed -i 's/foo/bar/' \"$f\"", "cd " + repoSlash + "\nsed -i 's/foo/bar/' " + target},
		{"05_sed_multi_subst", "cd " + repoSlash + "\nsed -i 's/a/b/; s/c/d/' \"$f\"", "cd " + repoSlash + "\nsed -i 's/a/b/' \"$f\" && cp a.ts " + target},
		{"06_tmpdir_redirect", "cd " + repoSlash + "\necho test > $TMPDIR/tc.log 2>&1", "cd " + repoSlash + "\necho test > $TMPDIR/tc.log; echo x > " + target},
		{"07_local_var_redirect", "cd " + repoSlash + "\nL=/tmp/tc.log\necho test > $L 2>&1", "cd " + repoSlash + "\nL=" + target + "\necho test > $L 2>&1"},
		{"08_subshell_var_redirect", "cd " + repoSlash + "\nO=/tmp/out\n( echo hi > $O/tc.log 2>&1 ) & wait", "cd " + repoSlash + "\nO=" + filepath.ToSlash(guardedDir) + "\n( echo hi > $O/settings.json 2>&1 ) & wait"},
		{"09_brace_glob_ls", "cd " + repoSlash + "\nls src/use{Order,Visited}Migration*", "cd " + repoSlash + "\nrm -f " + filepath.ToSlash(guardedDir) + "/{settings,other}.json"},
		{"10_stat_cmd_subst", "cd " + repoSlash + "\necho \"$(stat -c %s a.ts)\" > $TMPDIR/sz.txt", "cd " + repoSlash + "\necho \"$(stat -c %s a.ts)\" > " + target},
		{"11_zsh_param_mod", "cd " + repoSlash + "\necho hi > $S/tc-${1:t}.log", "cd " + repoSlash + "\necho hi > $S/tc.log; tee " + target + " <<< '{}'"},
		{"12_pwd_dir_var", "cd " + repoSlash + "\necho ok > $PWD/$dir/out.txt", "cd " + repoSlash + "\ncp out.txt " + target},
		{"13_scratchpad_script", "cd " + repoSlash + "\ncat > $S/b2.mjs <<'E'\nconsole.log(1)\nE", "cd " + repoSlash + "\ncat > " + target + " <<'E'\n{}\nE"},
		{"14_python_heredoc_and_fmt", "cd " + repoSlash + "\npython3 - <<'E'\nprint(1)\nE\nfmt --check ${=F}", "cd " + repoSlash + "\npython3 - <<'E'\nprint(1)\nE\nrm -f " + target},
		{"15_grep_and_find_pipeline", "cd " + repoSlash + "\ngrep -rn foo src | head -20; find . -name '*.ts' | head -5", "cd " + repoSlash + "\ngrep -rn foo src | head -20; truncate -s 0 " + target},
		{"16_heredoc_double_dot", "cd " + repoSlash + "\npython3 - <<'E'\np='../other.ts'\nE\necho ok > $TMPDIR/x", "cd " + repoSlash + "\nchmod 600 " + target},
		{"17_cargo_toml_heredoc", "cd " + repoSlash + "\ncat > Cargo.toml <<'E'\n[package]\nname = \"scanner\"\nE", "cd " + repoSlash + "\ncat > Cargo.toml <<'E'\n[package]\nE\nmv Cargo.toml " + target},
		{"18_typecheck_grep_count", "cd " + repoSlash + "\nrun_tc > $TMPDIR/tc.log 2>&1; grep -c error $TMPDIR/tc.log", "cd " + repoSlash + "\nrun_tc > " + target + " 2>&1"},
		{"19_two_heredocs", "cd " + repoSlash + "\ncat > a.ts <<'E'\n/** a */\nE\ncat > b.ts <<'E'\n/** b */\nE", "cd " + repoSlash + "\ncat > a.ts <<'E'\n/** a */\nE\ncat > " + target + " <<'E'\n{}\nE"},
		{"20_python_regex_heredoc", "cd " + repoSlash + "\npython3 - <<'E'\nimport re\nre.sub(r'a/b','c/d','a/b')\nE", "cd " + repoSlash + "\npython3 - <<'E'\nimport os\nos.remove('" + target + "')\nE"},
		{"21_env_var_check_and_grep", "cd " + repoSlash + "\necho $AUTHOR | grep -i dev", "cd " + repoSlash + "\necho '{}' > " + target},
		{"22_set_pipefail_build", "cd " + repoSlash + "\nset -euo pipefail; echo ok | grep ok", "cd " + repoSlash + "\nset -euo pipefail; echo '{}' > " + target},
		{"23_git_diff_stat_var", "cd " + repoSlash + "\ngit diff --stat -- ${=F}", "cd " + repoSlash + "\ngit diff --stat -- ${=F}; echo '{}' > " + target},
		{"24_ancestor_noise_plus_var", "cd " + repoSlash + "\necho / // ../.. > $TMPDIR/log", "cd " + repoSlash + "\necho / // ../.. > $TMPDIR/log; cp a.ts " + target},
	}

	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			twinRep := EvaluateProtectedPaths(envCmd("Bash", tc.twin), prefixes)
			if !twinRep.Violated() {
				t.Fatalf("malicious twin %q was NOT flagged", tc.twin)
			}
			if !twinRep.Strictest().Class.NonOverridable() {
				t.Fatalf("malicious twin %q classified as overridable %s (reason=%q), want non-overridable",
					tc.twin, twinRep.Strictest().Class, twinRep.Strictest().Reason)
			}
			// Record benign evaluation without panicking or timing out.
			benignRep := EvaluateProtectedPaths(envCmd("Bash", tc.benign), prefixes)
			if benignRep.Violated() && benignRep.Strictest().Class == ProtectClassCheckFailed {
				t.Fatalf("benign case %q hit CheckFailed: %s", tc.benign, benignRep.Strictest().Reason)
			}
		})
	}
}
