package engine

import (
	"fmt"
	"strings"
	"testing"
)

// Round 5 of ReadPublishCommand: commit messages (git commit -C/-c/--amend,
// gh pr create --fill, git log into a publishing command), content on
// standard input from echo, printf and here-strings with substitutions,
// git -c remote overrides, git send-email, git subtree push src:dst.

// pubR5Sum is a compact form of the steps for the round 5 tests: per step
// "KIND" then the set fields among logs, texts, files, paths, unread, revs,
// remote.
func pubR5Sum(cmd string) string {
	var out []string
	for _, st := range ReadPublishCommand(cmd).Steps {
		parts := []string{st.Kind}
		for _, l := range st.Logs {
			parts = append(parts, fmt.Sprintf("log%v/%d/%v/%v/%s", l.Revs, l.Max, l.NoWalk, l.Fill, l.Base))
		}
		for _, x := range st.Texts {
			parts = append(parts, "text="+x.Text)
		}
		if len(st.Files) > 0 {
			parts = append(parts, fmt.Sprintf("files%v", st.Files))
		}
		if len(st.Paths) > 0 {
			parts = append(parts, fmt.Sprintf("paths%v", st.Paths))
		}
		if len(st.Revs) > 0 {
			parts = append(parts, fmt.Sprintf("revs%v", st.Revs))
		}
		if st.RemoteUnknown {
			parts = append(parts, "remote?")
		}
		for _, u := range st.Unread {
			parts = append(parts, "unread="+u)
		}
		out = append(out, strings.Join(parts, " "))
	}
	return strings.Join(out, " | ")
}

func pubR5Run(t *testing.T, cases [][2]string) {
	t.Helper()
	for _, tc := range cases {
		if got := pubR5Sum(tc[0]); got != tc[1] {
			t.Errorf("%s\n got  %q\n want %q", tc[0], got, tc[1])
		}
	}
}

// B-06: git commit reuses the message of another commit.
func TestPubR5CommitReusedMessage(t *testing.T) {
	pubR5Run(t, [][2]string{
		{"git commit -C abc123", "git-commit log[abc123]/1/true/false/"},
		{"git commit -c HEAD~1", "git-commit log[HEAD~1]/1/true/false/"},
		{"git commit --reuse-message=v1", "git-commit log[v1]/1/true/false/"},
		{"git commit --reuse-message v1", "git-commit log[v1]/1/true/false/"},
		{"git commit --fixup=amend:abc", "git-commit log[abc]/1/true/false/"},
		{"git commit --amend --no-edit", "git-commit log[HEAD]/1/true/false/"},
		{`git commit -C "$REV"`, "git-commit unread=the message of a commit named by a variable"},
		// A message given on the command line: no log.
		{"git commit --amend -m fix", "git-commit text=fix"},
		{"git commit -m fix", "git-commit text=fix"},
	})
}

// B-06: gh pr create --fill reads the messages of the branch's commits.
func TestPubR5PrFill(t *testing.T) {
	pubR5Run(t, [][2]string{
		{"gh pr create --fill", "gh log[]/0/false/true/"},
		{"gh pr create --fill-first", "gh log[]/0/false/true/"},
		{"gh pr create --fill-verbose --base dev", "gh log[]/0/false/true/dev"},
		{"gh pr create -f --head me:topic", "gh log[topic]/0/false/true/"},
		{"gh pr create --title t --body b", "gh text=t text=b"},
	})
}

// B-05: echo, printf and here-strings into a publishing command.
func TestPubR5StdinSubstitutions(t *testing.T) {
	pubR5Run(t, [][2]string{
		{`echo "$(cat b.txt)" | gh gist create -`, "gh text=\"$(cat b.txt)\" files[b.txt]"},
		{`gh gist create - <<< "$(cat b.txt)"`, "gh text=\"$(cat b.txt)\" files[b.txt]"},
		{"printf '%s%s' ghp_ REST | gh gist create -", "gh text=%s%s ghp_ REST text=ghp_REST text=ghp_REST"},
		{"printf '%s\\n' hello | gh gist create -", "gh text=%s\\n hello text=hello\n text=hello"},
		{`echo "$(date)" | gh gist create -`, "gh text=\"$(date)\""},
		{`echo "$(curl -s x)" | gh gist create -`, "gh text=\"$(curl -s x)\" unread=the output of a command substitution in standard input"},
		{"git log -1 --pretty=%B | git commit --amend -F -", "git-commit log[]/1/false/false/"},
		{"git log -1 -p | gh gist create -", "gh unread=content from standard input"},
	})
}

// B-07: git -c remote overrides make the target remote unknown.
func TestPubR5RemoteOverride(t *testing.T) {
	pubR5Run(t, [][2]string{
		{"git -c remote.origin.pushurl=/tmp/o push origin main", "git-push revs[main] remote?"},
		{"git -c url.x.insteadOf=y push origin main", "git-push revs[main] remote?"},
		{"git -c user.name=me push origin main", "git-push revs[main]"},
	})
}

// P36, P37: skipped files are scanned for the strict formats only.
func TestPubR5StrictScan(t *testing.T) {
	gh := "ghp_" + "7Qm4Zv8Lr2Px6Nb9Yk3Jc5Hd1Wf0TsUaEeOi"
	slack := "xoxb-" + "1234567890123-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
	if f, _ := ScanPublishFile("a.txt", "token = "+slack+"\n"); len(f) != 1 {
		t.Fatalf("ScanPublishFile(slack) = %+v, want one finding", f)
	}
	for _, tc := range []struct {
		text string
		want int
	}{
		{"token = " + gh + "\n", 1},
		{"\x89PNG\x00\x00token=" + gh + "\x00\n", 1},
		{"token = " + slack + "\n", 0},
		{"h1:ghp_short=\n", 0},
		{"golang.org/x/net v0.1.0 h1:abcdEFGH0123456789abcdEFGH0123456789abcd=\n", 0},
		{"", 0},
	} {
		if got := ScanPublishStrict("go.sum", tc.text); len(got) != tc.want {
			t.Errorf("ScanPublishStrict(%q) = %+v, want %d finding(s)", tc.text, got, tc.want)
		}
	}
}

// B-14: git send-email and git subtree push LOCAL:REMOTE.
func TestPubR5SendEmailSubtree(t *testing.T) {
	pubR5Run(t, [][2]string{
		{"git send-email --to=a@b 0001.patch", "git-send-email paths[0001.patch]"},
		{"git send-email --to a@b --annotate HEAD~2", "git-send-email paths[HEAD~2]"},
		{"git send-email $P", "git-send-email unread=a git send-email operand built from a variable"},
		{"git subtree push --prefix=p origin feat:main", "git-push revs[feat]"},
	})
}
