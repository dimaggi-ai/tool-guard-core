package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// credentialStoreList returns the denied_path_prefixes of rule
// deny-credential-store-reads in a policy text.
func credentialStoreList(t *testing.T, text string) []string {
	t.Helper()
	var doc struct {
		Rules []struct {
			RuleID     string `yaml:"rule_id"`
			Conditions struct {
				ReadClassify struct {
					Require struct {
						Denied []string `yaml:"denied_path_prefixes"`
					} `yaml:"require"`
				} `yaml:"read_classify"`
			} `yaml:"conditions"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc.Rules {
		if r.RuleID == "deny-credential-store-reads" {
			return r.Conditions.ReadClassify.Require.Denied
		}
	}
	t.Fatal("no rule deny-credential-store-reads")
	return nil
}

// The credential stores tg protect installs are the stores of the opt-in
// reads pack: one list, so an entry added to one is added to the other.
func TestCredentialStoreCatalogMatchesTheReadsPack(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "policies", "coding_agent_reads.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The pack also denies a few stores at any depth (/**/.netrc); those are
	// the pack's own and the baseline does not carry them.
	var pack []string
	for _, p := range credentialStoreList(t, string(raw)) {
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			pack = append(pack, rest)
		} else if !strings.HasPrefix(p, "/**/") {
			t.Errorf("pack entry %q is neither under ~/ nor at any depth", p)
		}
	}
	var baseline []string
	for _, p := range credentialStoreList(t, codingAgentStarterPolicyTemplate) {
		rest, ok := strings.CutPrefix(p, "__HOME__/")
		if !ok {
			t.Errorf("baseline entry %q is not under __HOME__", p)
			continue
		}
		baseline = append(baseline, rest)
	}
	if strings.Join(pack, "\n") != strings.Join(baseline, "\n") {
		t.Errorf("credential stores differ\npack:     %q\nbaseline: %q", pack, baseline)
	}
	if len(baseline) < 60 {
		t.Errorf("catalog has %d stores, want at least 60", len(baseline))
	}
	seen := map[string]bool{}
	for _, p := range baseline {
		if seen[p] {
			t.Errorf("duplicate store %q", p)
		}
		seen[p] = true
	}
}
