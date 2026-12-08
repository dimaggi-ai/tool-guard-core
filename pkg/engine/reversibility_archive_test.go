package engine

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// An archive program that unpacks or packs writes files it did not name one
// by one, and can be told to write anywhere. Listing does not. Before this,
// "tar xf a.tar" and "unzip a.zip" were unknown commands with no risk trigger,
// so they ran unreviewed. The same for a GitHub action that changes something
// public: "gh pr close 5".
func TestArchiveAndPublicMutationRisk(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want string
	}{
		{"tar xf archive.tar", RiskWrite},
		{"tar -xzf archive.tar.gz", RiskWrite},
		{"tar cf out.tar src", RiskWrite},
		{"unzip archive.zip", RiskWrite},
		{"zip -r archive.zip src", RiskWrite},
		{"gunzip file.gz", RiskWrite},
		{"7z x archive.7z", RiskWrite},
		{"gh pr close 5", RiskPublish},
		{"gh pr comment 5 --body hi", RiskPublish},
		{"tar tf archive.tar", RiskNone},
		{"unzip -l archive.zip", RiskNone},
		{"7z l archive.7z", RiskNone},
		{"gh pr view 5", RiskNone},
		{"gh pr list", RiskNone},
	} {
		params, _ := json.Marshal(map[string]string{"command": c.cmd})
		env := domain.ActionEnvelope{ToolName: "Bash", Parameters: params}
		got, why := ReversibilityRisk(env, ClassifyReversibility(env), "/w")
		if c.want == RiskNone {
			if got != RiskNone {
				t.Errorf("%q: risk %q (%s), want none", c.cmd, got, why)
			}
			continue
		}
		if !slices.Contains(strings.Split(got, ","), c.want) {
			t.Errorf("%q: risk %q (%s), want %q", c.cmd, got, why, c.want)
		}
	}
}
