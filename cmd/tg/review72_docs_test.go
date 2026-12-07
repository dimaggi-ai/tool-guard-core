package main

import "testing"

func TestSecretEgressOperatorGuidesDiscloseShellCarveOutLimit(t *testing.T) {
	for _, parts := range [][]string{{"examples", "coding-agent-guard", "README.md"}, {"docs", "operating.md"}} {
		requireSentences(t, readRepoFile(t, parts...),
			"In a shell command, the host carve-out holds only when a listed URL is the one URL in the command, the command has no comment, and no other word reads as a host name or an IP address.",
			"A command can still send a known key to an unlisted host that it builds from a variable or reaches through a redirect.")
	}
}
