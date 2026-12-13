package engine

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// publishTestAWSKeyID is a synthetic AWS access key id: rule
// aws-access-token, class provider, excluded by ScanPublishFile.
func publishTestAWSKeyID() string { return "AKIA" + "Z7QK2M4XR6PV3NWB" }

func TestScanPublishFileFindsProviderKey(t *testing.T) {
	text := "line one\ntoken = " + secretTestPAT() + "\nline three\n"
	got, skipped := ScanPublishFile("config/settings.txt", text)
	if skipped {
		t.Fatal("config/settings.txt is not on the global path allowlist, but the scan skipped it")
	}
	want := []PublishFinding{{File: "config/settings.txt", Rule: "github-pat"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %+v, want %+v", got, want)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secretTestPAT()) || strings.Contains(string(b), secretTestPAT()[4:16]) {
		t.Fatalf("a finding holds the key text: %s", b)
	}
}

func TestScanPublishFileCleanText(t *testing.T) {
	if got, _ := ScanPublishFile("README.md", "# title\n\nno keys here\n"); len(got) != 0 {
		t.Fatalf("findings in clean text: %+v", got)
	}
}

func TestScanPublishFileSkipsGlobalAllowlistPaths(t *testing.T) {
	text := "token = " + secretTestPAT() + "\n"
	for _, p := range []string{"package-lock.json", "web/package-lock.json", "yarn.lock", "go.sum", "node_modules/x/index.js"} {
		got, skipped := ScanPublishFile(p, text)
		if !skipped || len(got) != 0 {
			t.Errorf("%s: skipped=%v findings=%+v, want skipped with no findings", p, skipped, got)
		}
		if _, skipped := ScanPublishFile(p, ""); !skipped {
			t.Errorf("%s: a path-only check does not report the skip", p)
		}
	}
	if _, skipped := ScanPublishFile("src/package-lock.json.go", text); skipped {
		t.Error("src/package-lock.json.go is skipped, but only the exact lock file name is on the allowlist")
	}
	// An image, font or program name skips binary content only: a text file
	// with such a name is scanned, and so is binary content with another name.
	for _, p := range []string{"assets/logo.png", "fonts/a.woff2", "bin/tool.exe", "x.gem"} {
		if got, skipped := ScanPublishFile(p, text); skipped || len(got) != 1 {
			t.Errorf("%s with text content: skipped=%v findings=%+v, want one finding", p, skipped, got)
		}
		if _, skipped := ScanPublishFile(p, "\x00"+text); !skipped {
			t.Errorf("%s with binary content is not skipped", p)
		}
		if PublishSkip(p, nil) {
			t.Errorf("%s: the path alone skips it", p)
		}
	}
	if got, skipped := ScanPublishFile("data/blob.txt", "\x00"+text); skipped || len(got) != 1 {
		t.Errorf("binary content with a text name: skipped=%v findings=%+v, want one finding", skipped, got)
	}
}

func TestScanPublishFileHonoursExcludedRules(t *testing.T) {
	known := map[string]bool{}
	for _, r := range secretRules {
		known[r.ID] = true
	}
	for _, id := range publishExcludedRules {
		if !known[id] {
			t.Errorf("excluded rule %q is not a pinned gitleaks rule", id)
		}
	}
	text := "aws_key = " + publishTestAWSKeyID() + "\n"
	if !secretTestHas(classifySecrets(text, maximumSecretMaxBytes), "aws-access-token") {
		t.Fatal("the synthetic AWS key id does not match aws-access-token; the test proves nothing")
	}
	if got, _ := ScanPublishFile("deploy.sh", text); len(got) != 0 {
		t.Fatalf("aws-access-token is excluded, but the scan reported %+v", got)
	}
}

func TestScanPublishFileReportsProviderClassOnly(t *testing.T) {
	text := secretTestGeneric() + "\n"
	r := classifySecrets(text, maximumSecretMaxBytes)
	generic := false
	for _, f := range r.Findings {
		generic = generic || f.Class == "generic"
	}
	if !generic {
		t.Skip("the synthetic generic key does not match a generic rule")
	}
	if got, _ := ScanPublishFile("app.cfg", text); len(got) != 0 {
		t.Fatalf("generic class reported: %+v", got)
	}
}

func TestReadPublishCommand(t *testing.T) {
	type step struct {
		Kind       string
		Dirs       []string
		Paths      []string
		Files      []string
		All        bool
		Update     bool
		Revs       []string
		DirUnknown bool
		Unread     int
	}
	cases := []struct {
		cmd  string
		want []step
	}{
		{"ls -la", nil},
		{"git status && git diff", nil},
		{"echo git add -A", nil},
		{"git add -A", []step{{Kind: "git-add", All: true}}},
		{"git add .", []step{{Kind: "git-add", Paths: []string{"."}}}},
		{"git add -u", []step{{Kind: "git-add", Update: true}}},
		{"git stage -- a.txt 'b c.txt'", []step{{Kind: "git-add", Paths: []string{"a.txt", "b c.txt"}}}},
		{"git commit -m 'add -A' -a", []step{{Kind: "git-commit", All: true}}},
		{"git commit -am msg", []step{{Kind: "git-commit", All: true}}},
		{"git commit -F notes.txt src/", []step{{Kind: "git-commit", Files: []string{"notes.txt"}, Paths: []string{"src/"}}}},
		{"git push", []step{{Kind: "git-push"}}},
		{"git push origin main +feat:refs/heads/feat :old", []step{{Kind: "git-push", Revs: []string{"main", "feat"}}}},
		{"git add -A && git commit -m x && git push", []step{{Kind: "git-add", All: true}, {Kind: "git-commit"}, {Kind: "git-push"}}},
		{"cd repo && git -C sub add .", []step{{Kind: "git-add", Dirs: []string{"repo", "sub"}, Paths: []string{"."}}}},
		{"cd ~/repo && git push", []step{{Kind: "git-push", Dirs: []string{"~/repo"}}}},
		{"cd $DIR && git add -A", []step{{Kind: "git-add", All: true, DirUnknown: true}}},
		{"cd repo; git add -A", []step{{Kind: "git-add", All: true, Dirs: []string{"repo"}}}}, // AltDirs holds the directory before cd
		{"(cd repo && git add -A)", []step{{Kind: "git-add", All: true, Dirs: []string{"repo"}}}},
		{"pushd repo && git commit -m x", []step{{Kind: "git-commit", Dirs: []string{"repo"}}}},
		{"GIT_DIR=x git add -A", []step{{Kind: "git-add", All: true, DirUnknown: true}}},
		{"git --git-dir=x add -A", []step{{Kind: "git-add", All: true, DirUnknown: true}}},
		{"git add $F", []step{{Kind: "git-add"}}},                           // PathsUnknown
		{"find . -name '*.txt' | xargs git add", []step{{Kind: "git-add"}}}, // PathsUnknown
		{"gh gist create notes.md -d 'my notes'", []step{{Kind: "gh", Files: []string{"notes.md"}}}},
		{"gh gist create", []step{{Kind: "gh", Unread: 1}}},
		{"gh gist edit 1234 -a extra.txt", []step{{Kind: "gh", Files: []string{"extra.txt"}}}},
		{"gh release create v1 dist/app.tgz 'dist/b.zip#Label' -F CHANGES.md", []step{{Kind: "gh", Files: []string{"CHANGES.md", "dist/app.tgz", "dist/b.zip"}}}},
		{"gh release upload v1 a.bin", []step{{Kind: "gh", Files: []string{"a.bin"}}}},
		{"gh api repos/o/r/contents/x --input body.json", []step{{Kind: "gh", Files: []string{"body.json"}}}},
		{"gh api gists -F files[a.txt][content]=@a.txt", []step{{Kind: "gh", Files: []string{"a.txt"}}}},
		{"gh api user", nil},
		{"gh pr list", nil},
	}
	for _, tc := range cases {
		var got []step
		for _, s := range ReadPublishCommand(tc.cmd).Steps {
			got = append(got, step{s.Kind, s.Dirs, s.Paths, s.Files, s.All, s.Update, s.Revs, s.DirUnknown, len(s.Unread)})
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.cmd, got, tc.want)
		}
	}
}

// The publish_scan verdict is a map under one flattened parameter key;
// the policy matches on parameters.publish_scan.status.
func TestResolveFieldUnderFlattenedParameter(t *testing.T) {
	fields := map[string]interface{}{
		"parameters.publish_scan": map[string]interface{}{"status": "found", "findings": []interface{}{}},
		"parameters.command":      "git push",
		"parameters.a.b":          "exact",
		"parameters.a":            map[string]interface{}{"b": "nested"},
	}
	if v, ok := resolveField("parameters.publish_scan.status", fields); !ok || v != "found" {
		t.Fatalf("parameters.publish_scan.status = %v, %v; want found, true", v, ok)
	}
	if v, ok := resolveField("parameters.a.b", fields); !ok || v != "exact" {
		t.Fatalf("an exact key must win over a nested value: got %v, %v", v, ok)
	}
	for _, p := range []string{"parameters.publish_scan.missing", "parameters.command.status", "parameters.other.status", "parameters.publish_scan.status.x"} {
		if v, ok := resolveField(p, fields); ok {
			t.Errorf("%s resolved to %v; want missing", p, v)
		}
	}
}
