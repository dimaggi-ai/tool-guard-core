package engine

import (
	"slices"
	"strings"
	"testing"
)

func TestCmdDecodeEscapes(t *testing.T) {
	cases := []struct{ in, want string }{
		{`dir`, `dir`},
		{`cd %%USERPROFILE%%\ndel x\r\n`, "cd %USERPROFILE%\ndel x\r\n"},
		{`a\tb\\c`, "a\tb\\c"},
		{`\x64el`, "del"},
		{`\x6`, "\x06"},
		{`\xg`, `\xg`},
		{`\144el`, "del"},
		{`\0144el`, "del"},
		{`\q`, `\q`},
		{`50%`, `50%`},
		{`end\`, `end\`},
		{`del`, "del"},
		{`\U00000064el`, "del"},
		{`> F`, "> F"},
		{`é`, "é"},
		{`\ug`, `\ug`},
	}
	for _, c := range cases {
		if got := cmdDecodeEscapes(c.in); got != c.want {
			t.Errorf("cmdDecodeEscapes(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMsysPathStarts(t *testing.T) {
	cases := []struct {
		in   string
		want []int
	}{
		{`/tmp/x`, []int{0}},
		{`//c`, nil},
		{`echo`, nil},
		{`/d/a=/tmp/x`, []int{0, 5}},
		{`a=/x:/y`, []int{2, 5}},
		{`--dir=/x`, []int{6}},
		{`x/y`, nil},
	}
	for _, c := range cases {
		if got := msysPathStarts(c.in); !slices.Equal(got, c.want) {
			t.Errorf("msysPathStarts(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestCmdPrintfOutput(t *testing.T) {
	cases := []struct {
		args []string
		out  string
		ok   bool
	}{
		{[]string{`%s\n`, "dir", "echo hi"}, `dir\necho hi\n`, true},
		{[]string{`%s %s`, "del", "F"}, "del F", true},
		{[]string{`%*s`, "1", "del F"}, "del F", true},
		{[]string{`%-5.2s|`, "abc"}, "ab   |", true},
		{[]string{`%.3s%s%s`, "delx", " ", "F"}, "del F", true},
		{[]string{`%.*s`, "3", "delx"}, "del", true},
		{[]string{`%.s|`, "del"}, "|", true},
		{[]string{`%c%c%c`, "dx", "ex", "lx"}, "del", true},
		{[]string{`%c|`, ""}, "|", true},
		{[]string{`%5s`, "ab"}, "   ab", true},
		{[]string{`%-4s%s`, "del", "F"}, "del F", true},
		{[]string{`%-*s|`, "-3", "a"}, "a  |", true},
		{[]string{`%.3b`, `\x64elx`}, "del", true},
		{[]string{`%b`, `\x64el`}, `\x64el`, true},
		{[]string{`%x`, "205"}, "cd", true},
		{[]string{`%X`, "0xcd"}, "CD", true},
		{[]string{`%x`, "-1"}, "ffffffffffffffff", true},
		{[]string{`%#x %o %u`, "255", "8", "7"}, "0xff 10 7", true},
		{[]string{`%d`, "'A"}, "65", true},
		{[]string{`%d|%i`, "abc", "12abc"}, "0|12", true},
		{[]string{`%05d %+d`, "42", "010"}, "00042 +8", true},
		{[]string{`%'d`, "7"}, "7", true},
		{[]string{`%.2f`, "1.5"}, "1.50", true},
		{[]string{`%e`, "x"}, "0.000000e+00", true},
		{[]string{`100%% %s`}, "100% ", true},
		{[]string{`del F`, "x"}, "del F", true},
		{[]string{`%(%s)T`, "x"}, "", false},
		{[]string{`%z`}, "", false},
	}
	for _, c := range cases {
		out, ok := cmdPrintfOutput(c.args)
		if out != c.out || ok != c.ok {
			t.Errorf("cmdPrintfOutput(%q) = %q, %v, want %q, %v", c.args, out, ok, c.out, c.ok)
		}
	}
}

func TestCmdNameSplit(t *testing.T) {
	cases := []struct{ in, name, rest string }{
		{`del./x`, `del`, `./x`},
		{`DEL.\x`, `DEL`, `.\x`},
		{`erase\dir\x`, `erase`, `\dir\x`},
		{`del/q`, `del`, `/q`},
		{`del:x`, `del`, `:x`},
		{`del+`, `del`, `+`},
		{`del[`, `del`, `[`},
		{`del]x`, `del`, `]x`},
		{`del(x`, `del`, `(x`},
		{`cd..`, `cd`, `..`},
		{`git.exe`, `git.exe`, ``},
		{`.del`, `.del`, ``},
		{`del`, `del`, ``},
		{`delx.y`, `delx.y`, ``},
		{`del"x"`, `del"x"`, ``},
	}
	for _, c := range cases {
		if name, rest := cmdNameSplit(c.in); name != c.name || rest != c.rest {
			t.Errorf("cmdNameSplit(%q) = %q, %q, want %q, %q", c.in, name, rest, c.name, c.rest)
		}
	}
}

// A program reads the words of its text itself; only a command of cmd is
// also read as cmd reads its own commands, with a backslash as a slash.
func TestCmdOwnCommandReading(t *testing.T) {
	cases := []struct {
		line, text string
		want       bool
	}{
		{`bash -c "echo \"$HOME\""`, `'bash' '-c' 'echo "$HOME"'`, true},
		{`bash -c "echo \"$HOME\""`, `'bash' '-c' 'echo /$HOME/'`, false},
		{`del "a\"b"`, `'del' 'a/b'`, true},
		{`DEL.\x`, `'DEL' './x'`, true},
		{`@del a\b`, `'del' 'a/b'`, true},
		{`if exist x del a\b`, `'del' 'a/b'`, true},
		{`%X% a\b`, `'` + string(rune(shellUnresolvedMark)) + `' 'a/b'`, true},
		{`git a\"b`, `'git' 'a/b'`, false},
		// cmd looks a program up by the name before , ; = / ( and gives
		// it the rest after a blank (Windows 11: argv, a b gave argv the
		// words , a b).
		{`rm, -rf D`, `'rm' ',' '-rf' 'D'`, true},
		{`argv;a b`, `'argv' ';a' 'b'`, true},
		{`argv(a b`, `'argv' '(a' 'b'`, true},
		{`.\x.exe/y a`, `'.\x.exe' '/y' 'a'`, true},
		{`call,bash -c "echo \"x\""`, `'bash' '-c' 'echo "x"'`, true},
		{`call,bash -c "echo \"x\""`, `'bash' '-c' 'echo /x/'`, false},
	}
	for _, c := range cases {
		got := cmdLineTexts(c.line)
		if slices.Contains(got, c.text) != c.want {
			t.Errorf("cmdLineTexts(%q) = %q; has %q: want %v", c.line, got, c.text, c.want)
		}
	}
	for _, w := range []string{`del`, `@ERASE`, `del/q`, `cd..`, "x" + string(rune(shellUnresolvedMark))} {
		if !cmdOwnStart(w) {
			t.Errorf("cmdOwnStart(%q) = false, want true", w)
		}
	}
	for _, w := range []string{`bash`, `git.exe`, `delx`, `C:/x/del.exe`} {
		if cmdOwnStart(w) {
			t.Errorf("cmdOwnStart(%q) = true, want false", w)
		}
	}
	for text, want := range map[string]string{
		`'a b' 'c'`:     `a b`,
		`'it'\''s' 'c'`: `it's`,
		`'x'`:           `x`,
		`{ 'x'; }`:      ``,
	} {
		if got := quotedFirstWord(text); got != want {
			t.Errorf("quotedFirstWord(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestCmdRedirectTarget(t *testing.T) {
	cases := []struct{ line, target, long string }{
		{`.bashrc,x`, `.bashrc`, `.bashrc,x`},
		{`a;b c`, `a`, `a;b`},
		{`a=b`, `a`, `a=b`},
		{`"a,b" c`, `a,b`, `a,b`},
		{`a^,b`, `a,b`, `a,b`},
		{`out\log&x`, `out/log`, `out/log`},
		{"a\nb", `a`, `a`},
	}
	for _, c := range cases {
		target, long, _, _ := cmdRedirectTarget(c.line, 0, false)
		if target != c.target || long != c.long {
			t.Errorf("cmdRedirectTarget(%q) = %q, %q, want %q, %q", c.line, target, long, c.target, c.long)
		}
	}
}

func TestTextReadsStdinDepth(t *testing.T) {
	// At the depth limit the text is not read: it counts as a shell and a
	// cmd that read standard input.
	if sh, cmd := textReadsStdin("ls", maxShellSubstDepth); !sh || !cmd {
		t.Errorf("textReadsStdin at the limit = %v, %v, want true, true", sh, cmd)
	}
	if sh, cmd := textReadsStdin("ls", 0); sh || cmd {
		t.Errorf("textReadsStdin(ls) = %v, %v, want false, false", sh, cmd)
	}
	if _, cmd := textReadsStdin("cmd", 0); !cmd {
		t.Errorf("textReadsStdin(cmd): cmd = false, want true")
	}
}

func TestCmdStartLines(t *testing.T) {
	cases := []struct {
		ws   []string
		head string
		k    int
		want []string
	}{
		// cmd removes the first and the last double quote.
		{[]string{"/c", "echo 50% done"}, "", 1, []string{"echo 50% done"}},
		// Two quotes around a name with a blank, words after them: the
		// name can be a program file, so the quotes can also stay.
		{[]string{"/c", `C:\Program Files\nodejs\npm.cmd`, "install"}, "", 1,
			[]string{`C:\Program Files\nodejs\npm.cmd install`, `"C:\Program Files\nodejs\npm.cmd" install`}},
		// With nothing after the quotes, or & in them, only rule 2.
		{[]string{"/c", "a b"}, "", 1, []string{"a b"}},
		{[]string{"/c", "a & b", "x"}, "", 1, []string{"a & b x"}},
		// A word Git Bash may write as a path with a blank in it is also
		// read in the quotes it adds: cmd then removes that quote and the
		// last one, and & is outside the quotes.
		{[]string{"/c", "/etc/hosts", "a & del F"}, "", 1,
			[]string{`/etc/hosts "a & del F"`, `/etc/hosts" "a & del F`}},
		{[]string{"/c", "dir"}, "", 1, []string{"dir"}},
	}
	for _, c := range cases {
		got := cmdStartLines(c.ws, c.head, c.k)
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("cmdStartLines(%q, %q, %d) = %q, missing %q", c.ws, c.head, c.k, got, w)
			}
		}
	}
}

// cmdIfCommand returns the command an if runs, after its condition.
func TestCmdIfCommand(t *testing.T) {
	for _, c := range []struct {
		raw, want string
		ok        bool
	}{
		{`if 1==1 del F`, "del F", true},
		{`if 1 == 1 del F`, "del F", true},
		{`if 1== 1 del F`, "del F", true},
		{`if 1 ==1 del F`, "del F", true},
		{`if 1 EQU 1 del F`, "del F", true},
		{`if a gtr b del F`, "del F", true},
		{`if /i not "%X%"=="y" goto end`, "goto end", true},
		{`if not defined A del F`, "del F", true},
		{`if exist "a b\c" del F`, "del F", true},
		{`if errorlevel 1 del F`, "del F", true},
		{`IF CMDEXTVERSION 2 del F`, "del F", true},
		{`@if "a b"=="c d" del F`, "del F", true},
		{`do if %i==a %i F`, "%i F", true},
		{`else if 1==1 del F`, "del F", true},
		{`call if 1==1 del F`, "del F", true},
		// , ; and a lone = end words; == in quotes is not the test.
		{`if,1==1 del F`, "del F", true},
		{`if;1==1 del F`, "del F", true},
		{`if=1==1 del F`, "del F", true},
		{`if 1,==,1 del F`, "del F", true},
		{`if,not,1==2,del F`, ",del F", true},
		{`if,exist,F,del F`, ",del F", true},
		{`if /i;a==A del F`, "del F", true},
		{`if 1 EQU,1 del F`, "del F", true},
		{`if "a==b" == "a==b" del F`, "del F", true},
		{`if "a==b"=="a==b" del F`, "del F", true},
		{`do,@,if 1==1 del F`, "del F", true},
		{`do @ if 1==1 del F`, "del F", true},
		// An operand glued to == runs to a blank, , or ; (= included);
		// after a blank, , or ; it ends at = too (Windows 11 runs).
		{`if not 1==1=x del F`, "del F", true},
		{`if not x=== del F`, "del F", true},
		{`if not 1 ==1=x del F`, "del F", true},
		{`if not 1 ===1 del F`, "del F", true},
		{`if 1 == =1 del F`, "del F", true},
		{`if x==,=x del F`, "del F", true},
		{`if not 1==1"x y" del F`, "del F", true},
		{`if not 1==1,=x del F`, ",=x del F", true},
		{`if not 1 == 1=x del F`, "=x del F", true},
		{`if not x=== =x del F`, "=x del F", true},
		// Other words end at any =, == included, and == before a word is
		// passed over; @ is part of a condition word.
		{`if not 1==1==x del F`, "del F", true},
		{`if 1 == 1==x del F`, "==x del F", true},
		{`if 1 EQU 1==x del F`, "==x del F", true},
		{`if exist .==x del F`, "==x del F", true},
		{`if==1==1 del F`, "del F", true},
		{`if == 1==1 del F`, "del F", true},
		{`if exist == . del F`, "del F", true},
		{`if 1== === 1 del F`, "del F", true},
		{`do==if 1==1 del F`, "del F", true},
		{`if @not == @not del F`, "del F", true},
		{`if @exist == @exist del F`, "del F", true},
		{`if not @exist==a=b del F`, "del F", true},
		{`if a=b==a=b del F`, "", false},
		{`if/i a==A del F`, "", false},
		{`echo if 1==1 del F`, "", false},
		{`if 1 foo 1 del F`, "", false},
		{`iffy 1==1 del F`, "", false},
	} {
		got, ok := cmdIfCommand(c.raw)
		if ok != c.ok || strings.TrimSpace(got) != c.want {
			t.Errorf("cmdIfCommand(%q) = %q, %v; want %q, %v", c.raw, got, ok, c.want, c.ok)
		}
	}
}

// cmdBlankSpaces writes the space characters that end a cmd word as blanks
// (Windows 11 runs: FF, VT, U+0085, U+00A0, U+1680, U+180E, U+2000-U+200A,
// U+2028, U+2029, U+202F, U+205F and U+3000 end a word; U+200B, U+FEFF,
// U+001C-U+001F and U+007F do not).
func TestCmdBlankSpaces(t *testing.T) {
	for in, want := range map[string]string{
		"del\fF":          "del F",
		"del\vF":          "del F",
		"del\u0085F":      "del F",
		"del\u00a0F":      "del F",
		"del\u180eF":      "del F",
		"del\u2002F":      "del F",
		"del\u3000F":      "del F",
		"del\u200bF":      "del\u200bF",
		"del\ufeffF":      "del\ufeffF",
		"del\x1fF":        "del\x1fF",
		"del\tF\r\nx y":   "del\tF\r\nx y",
		"del\xffF\u00a0G": "del\xffF G",
	} {
		if got := cmdBlankSpaces(in); got != want {
			t.Errorf("cmdBlankSpaces(%q) = %q, want %q", in, got, want)
		}
	}
}

// cmdProgramLines cuts the program name at the first , ; = / ( outside
// double quotes ("argv.exe",a and arg"v.exe",a ran argv.exe on Windows 11).
func TestCmdProgramLines(t *testing.T) {
	for in, want := range map[string]string{
		`rm, -f F`:         `rm , -f F`,
		`"rm", -f F`:       `"rm" , -f F`,
		`r"m", -f F`:       `r"m" , -f F`,
		`"a,b" x`:          ``,
		`"C:/x y/p.exe";a`: `"C:/x y/p.exe" ;a`,
		`rm -f F`:          ``,
		`,rm`:              ``,
	} {
		got := cmdProgramLines(in)
		if got[0] != in || (want == "") != (len(got) == 1) || (want != "" && got[1] != want) {
			t.Errorf("cmdProgramLines(%q) = %q, want the text and %q", in, got, want)
		}
	}
}

// cmdBlockOpens: a ( where a command starts opens a block (for %i in (1)
// do @(del F) deletes F on Windows 11); a ( glued to another word, in the
// condition of an if or in the words of echo does not (if not (a)==rem P
// runs P, if 1==1 echo (P) writes (P)).
func TestCmdBlockOpens(t *testing.T) {
	for cur, want := range map[string]bool{
		"":                    true,
		"@":                   true,
		" do ":                true,
		"for %i in (1) do @":  true,
		"for %i in (1) do @@": true,
		"if 1==1 @":           true,
		"if 1==1,@":           true,
		"echo@":               false,
		"echo @":              false,
		"do":                  false,
		"if exist a":          false,
		"if 1==1 ":            true,
		"if 1==1,":            true,
		"if not exist a ":     true,
		"if 1 EQU 1 ":         true,
		"if/i a==a ":          true,
		"if 1==1 if 2==2 ":    true,
		"else ":               true,
		"do if 1==1 ":         true,
		"for %i in ":          true,
		"if ":                 false,
		"if not ":             false,
		"if not exist ":       false,
		"if not defined ":     false,
		"if 1 EQU ":           false,
		"if 1== ":             false,
		"if 1==1 echo ":       false,
		"if 1==1 rem ":        false,
		"do echo ":            false,
		"else echo ":          false,
		"do if not ":          false,
	} {
		if got := cmdBlockOpens(cur); got != want {
			t.Errorf("cmdBlockOpens(%q) = %v, want %v", cur, got, want)
		}
	}
	ts, _ := cmdLine(`for %i in (1) do @(del F)`, true, false)
	if !strings.Contains(strings.Join(ts, "\n"), "'del' 'F'") {
		t.Errorf("cmdLine(do @(del F)) = %q, want a reading of del F", ts)
	}
	for _, line := range []string{`if 1==1 echo (del F)`, `for %i in (1) do echo (del F)`, `if 1==2 echo a else echo (del F)`} {
		if ts, _ := cmdLine(line, true, false); strings.Contains(strings.Join(ts, "\n"), "'del' 'F'") {
			t.Errorf("cmdLine(%q) = %q, want no reading of del F", line, ts)
		}
	}
}

// cmdSetValues gives a later line the value set gave a name on an earlier
// line.
func TestCmdSetValues(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"set X=del\n%X% F", "set X=del\ndel F"},
		{"set X=^> F\necho hi %X%", "set X=^> F\necho hi > F"},
		{"set \"X=& del F\"\necho %X%", "set \"X=& del F\"\necho & del F"},
		{"SET x=a & echo b\necho !X!", "SET x=a & echo b\necho a "},
		{"set /a X=1\necho %X%", "set /a X=1\necho %X%"},
		{"set X=1\necho %Y%", "set X=1\necho %Y%"},
		{"echo %X%\nset X=1", "echo %X%\nset X=1"},
		{"settings X=1\necho %X%", "settings X=1\necho %X%"},
		{"set X=1", "set X=1"},
		{"  @set,X=dir\n%x%", "  @set,X=dir\ndir"},
	} {
		if got := cmdSetValues(c.in); got != c.want {
			t.Errorf("cmdSetValues(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// cmdEchoLines returns what the echo commands of cmd /c write.
func TestCmdEchoLines(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{`cmd //c "echo del F"`, []string{"del F"}},
		{`cmd //c "echo a & echo b"`, []string{"a\nb"}},
		{`cmd //c "echo.del F"`, []string{".del F\ndel F"}},
		// cmd can start the command at echo:del or at del (cmdStarts):
		// one text for each reading (cmdLine).
		{`cmd //c "echo:del F"`, []string{":del F\ndel F", "del F"}},
		{`cmd //c "echo .x"`, []string{".x\nx"}},
		{`cmd //c "@ECHO del F"`, []string{"del F"}},
		{`cmd //c "dir"`, nil},
		{`cmd //c "echo"`, []string{""}},
	} {
		w := commandWords(tokenizeShellZsh(c.cmd))
		if got := cmdEchoLines(w); !slices.Equal(got, c.want) {
			t.Errorf("cmdEchoLines(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
}
