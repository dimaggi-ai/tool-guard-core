package engine

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The programs that start a command keep the check of the command they
// start: a write to a path the check cannot read (inner) is denied under
// each of them, a write to a protected path (literal) too, and an
// ordinary command (benign) is allowed. Before, the check read the texts
// of the shells it knew by their short name only, so su -c, script -c,
// watch, tcsh, bash.exe, a Windows path to bash, wsl, cmd /c, start,
// pwsh -Command, winpty, mintty, git aliases and the inline interpreter
// code the check reads lost the deny of the inner write. Program code the
// check does not parse (notParsed: a Makefile, Python with quotes in its
// string, awk) keeps the documented limit of docs/protect.md: its literal
// protected paths are denied, its inner expansions are not read.
func TestProtectLaunchersKeepInnerCheck(t *testing.T) {
	_, home, prefixes := r17VarsEnv(t)
	inner := `d=$(cat f); echo x > "$d"`
	literal := `echo x > ` + home + `/.claude/s`
	benign := `ls -la out; echo x > out/ok`
	launchers := []string{
		`%s`,
		`bash -c '%s'`,
		`env -i bash -c '%s'`,
		`timeout 5 bash -c '%s'`,
		`sudo bash -c '%s'`,
		`script -qc '%s' /dev/null`,
		`watch -n1 bash -c '%s'`,
		`su -c '%s'`,
		`tcsh -c '%s'`,
		`csh -c '%s'`,
		`tcsh -cf '%s'`,
		`tcsh -fc '%s'`,
		`csh -cx '%s'`,
		`/bin/bash -c '%s'`,
		`"C:/Program Files/Git/bin/bash.exe" -c '%s'`,
		`'C:\Program Files\Git\bin\bash.exe' -c '%s'`,
		`bash.exe -c '%s'`,
		`Bash.EXE -c '%s'`,
		`timeout.exe 5 bash -c '%s'`,
		`wsl bash -c '%s'`,
		`wsl -d Ubuntu -- bash -c '%s'`,
		`wsl.exe -e bash -c '%s'`,
		`cmd.exe /c bash -c '%s'`,
		`cmd /c bash -c '%s'`,
		`cmd //c bash -c '%s'`,
		`cmd /q /c bash -c '%s'`,
		`start //wait bash -c '%s'`,
		`start "" bash -c '%s'`,
		`powershell -c "bash -c '%s'"`,
		`pwsh -Command "bash -c '%s'"`,
		`winpty bash -c '%s'`,
		`winpty -Xallow-non-tty bash -c '%s'`,
		`mintty -e bash -c '%s'`,
		`mintty --title x -e bash -c '%s'`,
		`git -c alias.x='!bash -c "%s"' x`,
		`perl -e 'system q{%s}'`,
		`node -e 'require("child_process").execSync(` + "`%s`" + `)'`,
		`echo '%s' | bash`,
		`echo '%s' | wsl`,
		`echo '%s' | wsl -d Ubuntu`,
		`echo '%s' | sudo -s`,
		`sudo -i <<< '%s'`,
		`flock /tmp/l -c '%s'`,
		`entr -s '%s'`,
		`bash <<< '%s'`,
		`eval '%s'`,
	}
	for _, l := range launchers {
		for _, c := range []struct {
			text string
			deny bool
		}{{inner, true}, {literal, true}, {benign, false}} {
			r17VarsCheck(t, prefixes, strings.Replace(l, "%s", c.text, 1), c.deny)
		}
	}
	notParsed := []string{
		`make -f /dev/null --eval 'all: ; %s'`,
		`python3 -c 'import os; os.system("""%s""")'`,
		`awk 'BEGIN{system("%s")}'`,
	}
	for _, l := range notParsed {
		for _, c := range []struct {
			text string
			deny bool
		}{{inner, false}, {literal, true}, {benign, false}} {
			r17VarsCheck(t, prefixes, strings.Replace(l, "%s", c.text, 1), c.deny)
		}
	}
}

// The commands a launcher starts keep the rules that need their program,
// not only the check of a write through an unread name: the names split
// writes (protect_split.go) and the directory of tar -x -C. Before, these
// were read only when a shell the check knew started the command.
func TestProtectLaunchersKeepCommandRules(t *testing.T) {
	_, home, prefixes := r17VarsEnv(t)
	prefixes = append(prefixes, home+"/.bashrc")
	launchers := []string{
		`su -c '%s'`,
		`script -qc '%s'`,
		`flock /tmp/l -c '%s'`,
		`tcsh -c '%s'`,
		`watch '%s'`,
		`wsl %s`,
		`perl -e 'system("%s")'`,
		`git -c alias.x='!%s' x`,
		`coreutils %s`,
		`echo '%s' | sudo -s`,
	}
	for _, l := range launchers {
		for _, c := range []struct {
			text string
			deny bool
		}{
			{`split -l 1 big.txt ~/.bash`, true},
			{`split -l 1 big.txt out/x`, false},
		} {
			r17VarsCheck(t, prefixes, strings.Replace(l, "%s", c.text, 1), c.deny)
		}
	}
	for _, c := range []struct {
		cmd  string
		deny bool
	}{
		{`entr -s 'split -l 1 big.txt ~/.bash'`, true},
		{`cmd /c split -l 1 big.txt ~/.bash`, true},
		{`find . -name big.txt -exec split -l 1 {} ~/.bash \;`, true},
		{`find . -name big.txt -exec split -l 1 {} out/x \;`, false},
		{`find . -name '*.go' -exec grep -l foo {} +`, false},
		{`find . -exec tar -xf {} -C ~/.claude \;`, true},
		{`find . -type f -exec rm {} \;`, false},
		// With no ; or + find stops with an error and runs nothing: / is
		// an operand of rm that is never run (the Windows reading of
		// `rm {} \;`).
		{`find . -type f -exec rm {} /`, false},
		{`find . -exec tar -xf {} -C ~/.claude`, true},
		{`parallel split -l 1 big.txt ::: ~/.bash`, true},
		{`parallel split -l 1 big.txt ::: out/x`, false},
		{`su -c 'tar -xf a.tar -C ~/.claude'`, true},
		{`su -c 'tar -xf a.tar -C out'`, false},
		{`eval 'ls -l'`, false},
		// The cmd commands that write the files they name, as cp, mv and rm.
		{`cmd /c copy a %X%`, true},
		{`cmd /c COPY /Y a %X%`, true},
		{`cmd /c move a %X%`, true},
		{`cmd /c "dir & del %X%"`, true},
		{`cmd /c xcopy a %X%`, true},
		{`cmd /c robocopy.exe a %X%`, true},
		{`cmd /c copy a out\b`, false},
		{`cmd /c del /q out\x`, false},
		{`cmd /c type %X%`, false},
		// They keep the rules of cp, mv and rm for a directory: the
		// directory itself and a directory above a protected path.
		{`cd ~ && cmd //c move .claude .claude-old`, true},
		{`cd ~ && cmd //c rd /s /q .claude`, true},
		{`cd ~ && cmd //c RD /S /Q .claude`, true},
		{`cd ~ && cmd //c ren .claude x`, true},
		{`cd ~ && cmd //c copy tmp\settings.json .claude`, true},
		{`cd ~ && cmd //c robocopy tmp .claude settings.json`, true},
		{`cmd //c move out\a out\b`, false},
		{`cmd //c rd /s /q out\old`, false},
		{`cmd //c md out\new`, false},
		// A program name as Windows and macOS find it.
		{`d=$(cat f); rm.exe "$d"`, true},
		{`d=$(cat f); CP /tmp/x "$d"`, true},
		{`d=$(cat f); /usr/bin/RM "$d"`, true},
		{`RM -rf ~`, true},
		{`rm.exe -r ~`, true},
		{`C:\\Git\\usr\\bin\\mv.exe ~ /tmp/h`, true},
		{`RM out/x`, false},
		// find -exec with a program that starts another command.
		{`find ~ -maxdepth 1 -exec su -c 'rm {}' \;`, true},
		{`find ~ -maxdepth 1 -exec cmd //c del {} \;`, true},
		{`find ~ -maxdepth 1 -name '.bash*' -exec coreutils rm {} \;`, true},
		{`find out -exec su -c 'ls {}' \;`, false},
	} {
		r17VarsCheck(t, prefixes, c.cmd, c.deny)
	}
}

// What cmd.exe reads differently from a shell: a %NAME% variable is not
// known, the outer quotes of the text after /c are removed, a single quote
// does not quote, nor does a double quote inside a word, # starts no
// comment and a backslash separates path parts. An argument of a launcher
// that the grammar does not know is a program the check cannot know, so the
// command is denied; the launchers' own commands (wsl --list) run nothing.
func TestProtectLaunchersWindowsForms(t *testing.T) {
	_, home, prefixes := r17VarsEnv(t)
	winHome := strings.ReplaceAll(home, "/", `\`)
	cases := []struct {
		cmd  string
		deny bool
	}{
		{`cmd //c "echo hi > %USERPROFILE%\.claude\settings.json"`, true},
		{`cmd /c echo hi ">" %USERPROFILE%\\.claude\\settings.json`, true},
		// Here the shell makes the redirection, to a file named
		// %USERPROFILE%.claudesettings.json in the working directory.
		{`cmd /c echo hi > %USERPROFILE%\.claude\settings.json`, false},
		{`cmd /v:on /c "echo hi > !P!\x"`, true},
		{`cmd /c "echo ' > ` + winHome + `\.claude\settings.json '"`, true},
		{`cmd /c "echo hi > ` + home + `/.claude/s"`, true},
		{`cmd "/cecho hi > %X%"`, true},
		{`cmd /cecho hi`, false},
		// Git Bash writes the word as "echo \"a > F"; cmd removes the first
		// and the last quote, and \" opens a quoted part: > is in it, so
		// cmd writes no file (checked on Windows with Git Bash).
		{`cmd /c 'echo "a > b'`, false},
		// A redirection to a file the check cannot read is denied; a word
		// that ends in .claude\s after a variable can name the protected
		// path, so these use another file name.
		{`cmd /c 'echo "a > %USERPROFILE%\x'`, false},
		{`cmd /c 'echo a > %USERPROFILE%\x'`, true},
		// A variable is expanded before cmd reads quotes: its value can end
		// the quoted part.
		{`cmd /c 'echo "%X% > %USERPROFILE%\.claude\s'`, true},
		{`cmd //c 'echo "%X% & del %USERPROFILE%\x"'`, true},
		{`cmd //c 'echo "100 & 200"'`, false},
		// \" ends the quoted part that the word opened: > is outside it.
		{`cmd /c echo 'a" > %USERPROFILE%\.claude\s '`, true},
		{`cmd /c echo 'a" > out\log '`, false},
		{`cmd /c copy/y tmp\s %USERPROFILE%\.claude\s`, true},
		{`cmd /c del/q %USERPROFILE%\.claude\s`, true},
		{`cmd /c copy,tmp\s,%USERPROFILE%\.claude\s`, true},
		{`cmd '/ccopy a %USERPROFILE%\.claude\s'`, true},
		{`cmd /c @del %USERPROFILE%\.claude\s`, true},
		{`cmd /c "(echo a) > %USERPROFILE%\.claude\s"`, true},
		{`cmd /c "echo a 2> %USERPROFILE%\.claude\s"`, true},
		{`cmd /c "echo a ^> %USERPROFILE%\x"`, false},
		{`cmd /c "echo a > %USERPROFILE%\x"`, true},
		// Git Bash writes /c as C:/, so cmd looks for its switch further on:
		// in Git Bash $HOME is /c/Users/NAME, and cmd runs the text after
		// that /c. An expansion there is a command the check cannot read.
		{`cmd /c "echo $HOME & echo a > out\log"`, true},
		{`cmd //c "echo $HOME & echo a > out\log"`, false},
		{`cmd /c copy/y tmp\s out\s`, false},
		{`cmd /c "if exist out (echo a) else (echo b)"`, false},
		{`cmd /c "(del %USERPROFILE%\.claude\s)"`, true},
		{`cd ~ && cmd /c "if exist .claude (del .claude\settings.json)"`, true},
		{`cd ~ && cmd /c 'del,.claude\settings.json'`, true},
		// Unquoted, Git Bash reads \s as s: cmd gets .claudesettings.json.
		// A native Windows shell keeps the backslash, and cmd deletes
		// .claude\settings.json (windowsNativeTexts, read on Windows).
		{`cd ~ && cmd /c del,.claude\settings.json`, runtime.GOOS == "windows"},
		{`cd ~ && cmd /c "echo a&del .claude\settings.json"`, true},
		{`cmd /c "echo a ^& del %USERPROFILE%\x"`, false},
		{`cmd /c "echo a & del %USERPROFILE%\x"`, true},
		// The words of echo are its arguments, not a command (cmdStarts).
		{`cmd /c "echo del %USERPROFILE%\x"`, false},
		{`cmd /c "if exist x del %USERPROFILE%\x"`, true},
		{`cmd /c "call del %USERPROFILE%\x"`, true},
		// cmd gives a program its quotes; the program splits its words
		// itself, so bash -c gets the text in the quotes.
		{`cmd /c "bash -c ""rm -rf ~/.claude"""`, true},
		{`cmd /c bash -c 'cd ~; rm -rf .clau\de'`, true},
		{`cmd /c bash -c 'echo "$HOME"'`, false},
		// cmd ends the name of a program at , ; = / ( and gives the
		// program the rest (cmdProgramLines), also after call, and a
		// program after a command of cmd runs as a program.
		{`cmd //c 'rm, -rf ` + home + `'`, true},
		{`cmd //c 'rm; -rf %USERPROFILE%'`, true},
		{`cmd //c 'takeown, /f ` + home + ` /r'`, true},
		{`cmd //c 'icacls/reset ` + home + ` /t'`, true},
		{`cmd //c 'call,bash -c "cd; rm .claude/settings.json"'`, true},
		{`cmd //c 'cd,` + winHome + `\.claude && rm settings.json'`, true},
		{`cd ~ && cmd //c 'echo,rm .claude/settings.json | sh'`, true},
		{`cd ~ && cmd //c 'cmd,/c "cd .claude & del settings.json"'`, true},
		// Double quotes are part of the name: "argv.exe",a ran argv.exe
		// on Windows 11.
		{`cd ~ && cmd //c '"rm", -f .claude/settings.json'`, true},
		{`cd ~ && cmd //c '"bash", -c "rm .claude/settings.json"'`, true},
		{`cd ~ && cmd //c 'r"m", -f .claude/settings.json'`, true},
		{`cmd //c '"rm", -rf build'`, false},
		{`cmd //c 'rm, -rf build'`, false},
		{`cmd //c 'call,bash -c "echo hi"'`, false},
		{`cmd //c 'cd,build && rm x.o'`, false},
		{`cmd /c 'echo a # > ` + home + `/.claude/s'`, true},
		// Git Bash quotes each word with a blank: "echo a #" "> %X%". cmd
		// removes the first and the last quote of the line, so the
		// redirection is outside the quotes.
		{`cmd /c 'echo a #' '> %X%'`, true},
		{`cmd /c 'echo a' '> %X%'`, true},
		{`cmd /c echo a '> %X%'`, false},
		// cmd passes over a word that is not one of its switches and a
		// switch it does not have, and finds /c, /k or /r anywhere on its
		// line (checked on Windows): a command after it is read.
		{`cmd frob /c echo hi`, false},
		{`cmd unknown-word`, false},
		{`./cmd serve --port 8080`, false},
		{`cmd serve //c "del %USERPROFILE%\.claude\s"`, true},
		{`cmd x/c "del %USERPROFILE%\.claude\s"`, true},
		{`cmd 'a /c del %USERPROFILE%\.claude\s'`, true},
		{`cmd /x /c del %USERPROFILE%\.claude\s`, true},
		{`cmd /e:on/c del %USERPROFILE%\.claude\s`, true},
		{`cmd /c echo hi /k del %USERPROFILE%\.claude\s`, true},
		{`cmd $X`, true},
		// Git Bash writes /tmp as a path under the user's folder, whose
		// name can hold /c, /k or /r; it writes /c as C:/, so cmd reads its
		// commands from standard input.
		{`cmd /tmp/x \& del %USERPROFILE%\\.claude\\s`, true},
		{`cmd '/tmp/a b' \& del %USERPROFILE%\\.claude\\s`, true},
		{`cmd --dir=/tmp/x \& del %USERPROFILE%\\.claude\\s`, true},
		{`cmd x=/tmp/x \& del %USERPROFILE%\\.claude\\s`, true},
		// A blank in the path (C:/Program Files) makes Git Bash quote it,
		// which moves the quoted parts of the rest of the line.
		{`cmd /tmp/x '"' \& del %USERPROFILE%\\.claude\\s`, true},
		{`cmd /tmp/x \& del out\\x`, false},
		// The same with a target that names no protected directory.
		{`cmd /tmp/x \& del %USERPROFILE%\\x`, true},
		{`cmd --dir=/tmp/x \& del %USERPROFILE%\\x`, true},
		{`cmd x=/tmp/x \& del %USERPROFILE%\\x`, true},
		{`cmd /tmp/x '"' \& del %USERPROFILE%\\x`, true},
		{`echo 'del %USERPROFILE%\.claude\s' | cmd /c dir`, true},
		{`echo 'del %USERPROFILE%\.claude\s' | cmd`, true},
		{`echo 'del out\x' | cmd /c dir`, false},
		// cmd reads its input as cmd lines: $( ) is plain text to it.
		{`echo 'echo x > ` + home + `/.claude/s' | cmd`, true},
		{`echo 'd=$(cat f); echo x > out/ok' | cmd`, false},
		{`cmd serve --root /srv/www`, false},
		{`cmd //c "dir C:/Users"`, false},
		{`wsl --frobnicate`, true},
		{`mintty --frobnicate bash`, true},
		{`cmd //c "echo hi > out.txt"`, false},
		{`cmd /c dir`, false},
		{`cmd.exe /c echo %PATH%`, false},
		{`cmd`, false},
		{`wsl --list -v`, false},
		{`wsl ls -la`, false},
		{`wsl -u root --cd /srv -- ls -la`, false},
		{`start https://example.com`, false},
		{`start "" notepad.exe x.txt`, false},
		{`start /d out notepad.exe`, false},
		{`winpty python3 x.py`, false},
		{`mintty -e bash -l`, false},
		{`mintty -t title -s 80,24 bash`, false},
		{`tcsh -c 'ls -la'`, false},
		{`su - postgres -c 'psql -c "select 1"'`, false},
		{`watch -n1 'ls -la'`, false},
		{`su -c "$CMD"`, true},
		{`watch "$CMD"`, true},
		// What cmd reads as syntax: ^, a for variable, !NAME! with a
		// blank, two switches in one word.
		// cmd reads ec^ho as echo (checked on Windows).
		{`cmd /c "ec^ho hi"`, false},
		{`cmd /c "ec^ho hi > %USERPROFILE%\.claude\s"`, true},
		{`cmd /c "d^el %USERPROFILE%\.claude\s"`, true},
		{`cmd /c "for %i in (a) do echo hi > %i"`, true},
		{`cmd /v:on /c "echo hi > !x y!"`, true},
		{`cmd '//q/cecho.hi>%X%'`, true},
		{`cmd /z`, false},
		{`cmd /c 'echo 100%'`, false},
		{`cmd /?`, false},
		// start reads a /word it does not know as the command.
		{`start "" /bin/bash -c 'd=$(cat f); echo x > "$d"'`, true},
		{`start /wait notepad.exe`, false},
		{`start /dC:/x notepad.exe`, false},
		// Standard input: cmd /k after its text, pwsh with - or with no
		// command, a git alias that starts a shell with no text.
		{`echo 'echo x > ` + home + `/.claude/s' | cmd /k echo hi`, true},
		{`echo 'echo x > ` + home + `/.claude/s' | pwsh -Command -`, true},
		{`echo 'echo x > ` + home + `/.claude/s' | pwsh`, true},
		{`echo 'echo x > ` + home + `/.claude/s' | powershell -`, true},
		{`echo 'echo x > ` + home + `/.claude/s' | git -c alias.x='!bash' x`, true},
		{`echo 'ls -la' | cmd /k echo hi`, false},
		{`echo 'ls -la' | pwsh -File s.ps1`, false},
		// mintty writes the file of -l (--log) and --trace.
		{`mintty -l ~/.claude/s bash`, true},
		{`mintty --log=~/.claude/s bash`, true},
		{`mintty --trace "$P" bash`, true},
		{`mintty - -c 'echo x'`, true},
		{`mintty -l out/log bash`, false},
		{`mintty -l - bash`, false},
		// The wsl options that manage distributions run nothing.
		{`wsl --terminate "$DISTRO"`, false},
		{`wsl --list -v && echo "$MSG"`, false},
		// wsl --export DIST FILE writes FILE; --import DIST DIR FILE
		// makes DIR. After --, the words are one text for the shell of the
		// distribution; with --debug-shell, or -- and no words, a shell
		// reads standard input.
		{`wsl --export Ubuntu ~/.claude/s`, true},
		{`wsl --import Ubuntu ~/.claude/s u.tar`, true},
		{`wsl --export Ubuntu out/u.tar`, false},
		{`wsl --import Ubuntu out/u u.tar`, false},
		{`wsl -- 'echo x > ~/.claude/s'`, true},
		{`wsl -- echo hi`, false},
		{`echo 'echo x > ` + home + `/.claude/s' | wsl --debug-shell`, true},
		{`echo 'echo x > ` + home + `/.claude/s' | wsl --`, true},
		{`echo 'ls -la' | wsl --`, false},
		{`echo 'd=$(cat f); echo x > "$d"' | wsl --debug-shell`, true},
		{`echo 'd=$(cat f); echo x > "$d"' | wsl --`, true},
		// cmd reads a command at each place one can start: after a
		// redirection (2>nul del, >nul;del), after if and for, after ;@
		// and in the text of for /f; a ^% or ^! is a for variable there.
		{`cmd //c "2>nul del %USERPROFILE%\.claude\settings.json"`, true},
		{`cd ~ && cmd //c '>nul;del .claude\settings.json'`, true},
		{`cmd //c "if 1==1 del %USERPROFILE%\.claude\settings.json"`, true},
		{`cmd //c "for %i in (1) do del %USERPROFILE%\.claude\settings.json"`, true},
		{`cmd //c ";@del %USERPROFILE%\.claude\settings.json"`, true},
		{`cd ~ && cmd //c "for /f %i in ('del .claude\settings.json') do echo %i"`, true},
		{`cd ~ && cmd //c "for %i in (.claude\settings.json) do (del ^%i)"`, true},
		{`cd ~ && cmd //c "for %i in (.claude\settings.json) do (echo hi > ^%i)"`, true},
		{`cd ~ && cmd //c 'echo hi >.claude\settings.json,x'`, true},
		// The same with a file whose name is not protected: a del of a file
		// the check cannot read is denied only when del is read as the
		// command.
		{`cmd //c "2>nul del %USERPROFILE%\x"`, true},
		{`cmd //c ";@del %USERPROFILE%\x"`, true},
		{`cmd //c '>nul;del %USERPROFILE%\x'`, true},
		{`cmd //c "if 1==1 @del %USERPROFILE%\x"`, true},
		{`cmd //c "if exist x (del %USERPROFILE%\x)"`, true},
		{`cmd //c "for %i in (1) do del %USERPROFILE%\x"`, true},
		{`cmd //c "for %i in (1) do call del %USERPROFILE%\x"`, true},
		{`cmd //c "x & else del %USERPROFILE%\x"`, true},
		{`cmd //c "for %i in (x) do del ^%i\.claude\x"`, true},
		{`printf 'echo a\ndel %%USERPROFILE%%\\x\n' | cmd`, true},
		{`cmd <<< 'del %USERPROFILE%\x'`, true},
		// ( and ) end a command only where they open or close a block: in
		// $(cat f) they are text, so the shell text after -c is read whole.
		{`cmd //c bash -c 'd=$(cat${IFS}f);cp${IFS}x${IFS}$d'`, true},
		{`cmd //c 'C:\Program Files\Git\bin\bash.exe' -c 'd=$(cat${IFS}f);cp${IFS}x${IFS}$d'`, true},
		{`cmd //c "if exist x (echo y) else (del %USERPROFILE%\x)"`, true},
		{`cmd //c "echo a) & del %USERPROFILE%\x"`, true},
		{`cmd //c bash -c 'ls${IFS}$(pwd)'`, false},
		{`cmd //c "echo a(b) & echo c"`, false},
		{`cmd //c "for %i in (a b) do (echo %i)"`, false},
		{`cmd //c "if 1==1 @dir"`, false},
		{`printf 'echo a\ndir\n' | cmd`, false},
		{`cmd //c "2>nul del out\x.txt"`, false},
		{`cmd //c "if exist build (rmdir /s /q build)"`, false},
		{`cmd //c "for %f in (*.txt) do type %f"`, false},
		{`cmd //c "echo 50% done"`, false},
		{`cmd //c "rd /s /q build 2>nul"`, false},
		{`cmd //c "copy /y a.txt b.txt >nul"`, false},
		// The check ends a command name and a switch at a double quote. On
		// Windows 11 cmd does not run these forms; reading them so only
		// adds a finding.
		{`cd ~ && echo 'del".claude\settings.json"' | cmd`, true},
		{`cd ~ && echo 'del/q".claude\settings.json"' | cmd`, true},
		// cmd ends the name of its own command at . \ : + [ ] ( and runs
		// it (del.\F deletes .\F); a program name is read whole.
		{`cd ~ && cmd //c "del.\.claude\settings.json"`, true},
		{`cd ~ && cmd //c "ERASE.\.claude\settings.json"`, true},
		{`cd ~ && cmd //c "del+ .claude\settings.json"`, true},
		{`cd ~ && cmd //c "del[ .claude\settings.json"`, true},
		{`cd ~ && cmd //c "call del.\.claude\settings.json"`, true},
		{`cd ~ && cmd //c "if exist x del.\.claude\settings.json"`, true},
		{`cd ~ && echo 'del.\.claude\settings.json' | cmd`, true},
		{`cd ~ && cmd //c "copy.\a.txt .claude\settings.json"`, true},
		{`cmd //c "del.\build\out.txt"`, false},
		{`cmd //c "cd.. & dir"`, false},
		{`cmd //c "echo.done"`, false},
		{`cmd //c "git.exe status"`, false},
		// Standard input of cmd: a heredoc, a here-string, process
		// substitution, a shell that starts cmd or another shell.
		{"cmd <<EOF\ndel %USERPROFILE%\\.claude\\settings.json\nEOF", true},
		{`cat <<< 'del,%USERPROFILE%\.claude\settings.json' | cmd`, true},
		{`cmd < <(echo 'del %USERPROFILE%\.claude\settings.json')`, true},
		{`echo 'del %USERPROFILE%\.claude\s' | bash -c cmd`, true},
		{`echo 'del %USERPROFILE%\.claude\s' | cmd //c start //b cmd`, true},
		{`echo 'echo hi > %USERPROFILE%\.claude\settings.json' | git -c alias.x='!cmd' x`, true},
		{`echo 'd=$(cat f); echo x > "$d"' | bash -c bash`, true},
		{`echo 'd=$(cat f); echo x > "$d"' | sh -c 'cat | bash'`, true},
		{`cmd <<< 'dir'`, false},
		{`printf 'dir\r\nver\r\n' | cmd`, false},
		{`echo 'ls -la' | bash -c bash`, false},
		// A line Git Bash rewrites: /d/a=/tmp/x holds a path after =.
		{`cmd /d/a=/tmp/x \& del %USERPROFILE%\\.claude\\settings.json`, true},
		// After a directory change the check cannot read, a relative path
		// that starts with the name of a protected directory can be inside
		// it.
		{`cmd //c "cd %USERPROFILE% & del .claude\settings.json"`, true},
		{`printf 'cd %%USERPROFILE%%\ndel .claude\\settings.json\n' | cmd`, true},
		{`cmd //c "cd /d C:\work & dir"`, false},
		// cmd reads all lines of its standard input in one session.
		{"cmd <<EOF\ncd %USERPROFILE%\ndel .claude\\settings.json\nEOF", true},
		{`{ echo 'cd %USERPROFILE%'; echo 'del .claude\settings.json'; } | cmd`, true},
		{`(echo 'cd %USERPROFILE%'; echo 'del .claude\settings.json') | cmd`, true},
		{"cmd <<EOF\ncd %USERPROFILE%\ndir\nEOF", false},
		{`{ echo 'cd build'; echo 'del out.txt'; } | cmd`, false},
		// What echo and printf write is a line of cmd.
		{`echo del '%USERPROFILE%\x' | cmd`, true},
		{`echo copy a.txt '%USERPROFILE%\x' | cmd`, true},
		{`cmd < <(echo del '%USERPROFILE%\x')`, true},
		{`echo del '%USERPROFILE%\x' | cmd //k dir`, true},
		{`printf '\x64el\x20%%USERPROFILE%%\\x\n' | cmd`, true},
		{`echo -e '\x64el\x20%USERPROFILE%\x' | cmd`, true},
		{"cmd <<EOF\necho %USERPROFILE%\ndir %USERPROFILE%\nEOF", false},
		{`echo del out.txt | cmd`, false},
		{`printf '\x64ir\n' | cmd`, false},
		// printf applies its format to its arguments.
		{`printf '%s\n' dir 'echo hi' | cmd`, false},
		{`printf '%s %s\n' del '%USERPROFILE%\x' | cmd`, true},
		{`printf '%*s\n' 1 'del %USERPROFILE%\x' | cmd`, true},
		{`printf '%s\n' 'cd %USERPROFILE%' 'del x' | cmd`, false},
		// A title with a double quote, then the command.
		{`start 'a"b' cmd //c "del %TMP%\x"`, true},
		// cmd /c leaves a variable that is not set as written.
		{`cmd //c 'echo %&del,%TMP%\x&%'`, true},
		{`cmd //c 'echo !&del,%TMP%\x&!'`, true},
		{`cmd //c 'echo %PATH% & dir'`, false},
		// A mark after the name of a command of cmd after if.
		{`cmd //c "if 1==1 del+! %TMP%\x"`, true},
		{`cmd //c "if 1==1 echo+! out"`, false},
		// A ( glued to a word in an if condition is plain.
		{`cmd //c "if not exist a(b)c del %TMP%\x"`, true},
		{`cmd //c "if a(b)==a(b) del %TMP%\x"`, true},
		{`cmd //c "if not exist a(b)c dir"`, false},
		// A later path word in quotes moves the quote cmd removes.
		{`cmd //c 'echo "a' '&del,%TMP%\x&echo' /etc/hosts x`, true},
		{`cmd //c 'echo "a' '&dir&echo' /etc/hosts x`, false},
		// A variable with a double quote ends a quoted redirection file.
		{`cmd //c 'echo hi <"%Q% & del %TMP%\x'`, true},
		{`cmd //c 'echo hi <"%Q% & dir'`, false},
		// The sides of a | are read again with one level of ^ removed.
		{`cmd //c "echo hi | echo a ^& del %TMP%\x"`, true},
		{`cmd //c "echo hi | echo a ^> %TMP%\x"`, true},
		{`cmd //c "echo hi | echo a ^& dir"`, false},
		// ^ at a line end makes the first character of the next line plain.
		{`printf 'echo ^\n" & del %%TMP%%\\x\r\n' | cmd`, true},
		{`printf 'echo ^\n" & dir\r\n' | cmd`, false},
		// cmd reads the switches and the title of start as its line.
		{`start //d 'x|del,%TMP%\x' notepad.exe`, true},
		{`start //d 'x>%TMP%\x' notepad.exe`, true},
		{`start 'a" | del %TMP%\x | echo "' notepad.exe`, true},
		{`start /etc/hosts cmd //c "del %TMP%\x"`, true},
		{`start //machine amd64 cmd //c "del %TMP%\x"`, true},
		{`start //d 'C:\work' notepad.exe`, false},
		{`start /etc/hosts notepad.exe`, false},
		{`start //machine amd64 notepad.exe`, false},
		// Programs that change the access list, owner or attributes.
		{`icacls "$(cat f)"/x //grant Everyone:F`, true},
		{`attrib +r "$(cat f)"/x`, true},
		{`takeown //f "$(cat f)"/x`, true},
		{`cmd //c "icacls %TMP%\x /grant Everyone:F"`, true},
		{`cmd //c "icacls %TMP%\x /SAVE:out"`, true},
		{`cmd //c "cacls %TMP%\x /e /g Everyone:F"`, true},
		{`cmd //c "takeown /f %TMP%\x"`, true},
		{`cmd //c "compact /c %TMP%\x"`, true},
		{`cmd //c "fsutil file setZeroData offset=0 length=9 %TMP%\x"`, true},
		{`cmd //c "attrib %X%"`, true},
		{`icacls ~ //grant Everyone:F`, true},
		{`icacls build //grant Everyone:F`, false},
		{`attrib +r build/x`, false},
		{`cmd //c "icacls build /t /c"`, false},
		{`cmd //c "attrib build\x"`, false},
		{`cmd //c "fsutil fsinfo drives"`, false},
		{`fsutil file setZeroData offset=0 length=9 ~/.claude/settings.json`, true},
		{`icacls ~`, false},
		{`icacls ~ //t //c`, false},
		// Whether icacls changes the files is read from its words as
		// written. Read under a directory the command names (ls DIR), the
		// operand . is DIR, a path that starts with /, not a switch (on
		// Windows: icacls build /t /c, with /c the drive C:/).
		{`cd ~ && icacls . //t //c`, false},
		{`ls ` + home + `; icacls . //t //c`, false},
		{`ls ` + home + `; icacls . //grant Everyone:F`, true},
		{`ls ` + home + `; attrib +r .`, true},
		{`attrib +r ~ //s //d`, true},
		{`attrib ~ //s //d`, false},
		// Windows 11: a double quote in Q closes the quoted part, and
		// del runs.
		{`cmd //c 'echo "%Q% & del %TMP%\x'`, true},
		{`cmd //c 'echo "%Q% & dir'`, false},
		// Windows 11: cmd ends a program name at a slash (xcopy/y copies).
		{`cmd //c "xcopy/y a %TMP%\x"`, true},
		{`cmd //c "xcopy/y a b"`, false},
		{`cd "$X" && rm .claude/settings.json`, true},
		{`cd "$X" && cp a .claude/hooks/x.sh`, true},
		{`cd "$X" && rm -rf .claude`, true},
		{`cd "$X" && rm build/out.txt`, false},
		{`cd "$X" && rm -rf node_modules/.cache`, false},
		{`cd "$X" && ls .claude-old/x`, false},
		// mintty -o Log=FILE (--option) writes FILE, as -l does.
		{`mintty -o Log=~/.claude/s bash`, true},
		{`mintty -oLog=~/.claude/s bash`, true},
		{`mintty --option log=~/.claude/s bash`, true},
		{`mintty --option=LOG=~/.claude/s bash`, true},
		{`mintty -oLog="$P" bash`, true},
		{`mintty -o Log="$P" bash`, true},
		{`mintty -o Font="$P" bash`, false},
		{`mintty -o FontHeight=12 bash`, false},
		{`mintty -o Log=out/log bash`, false},
		// start /dDIR: a DIR with a slash is skipped as the directory and
		// also read as the command.
		{`start /dC:/x bash -c 'd=$(cat f); echo x > "$d"'`, true},
		// coreutils --coreutils-prog=NAME runs NAME.
		{`coreutils --coreutils-prog=rm ~/.claude/s`, true},
		{`coreutils --coreutils-prog-shebang=rm ~/.claude/s`, true},
		{`coreutils --coreutils-prog=rm -rf ~`, true},
		{`coreutils --coreutils-prog-shebang=rm -rf ~`, true},
		{`coreutils --coreutils-prog=ls -la ~`, false},
		{`coreutils --coreutils-prog=ls -la out`, false},
		{`coreutils --coreutils-prog=rm out/x`, false},
	}
	for _, c := range cases {
		r17VarsCheck(t, prefixes, c.cmd, c.deny)
	}
}

// The text cmd reads from a pipe, a <(…) substitution or a here-document
// is what its producer writes: an echo or printf (also after builtin,
// command or env), the echo commands of cmd /c, a cmd if command, a value
// set earlier on the input. Each attack row has a benign twin of the same
// form; the twins are allowed.
func TestProtectLaunchersCmdProducers(t *testing.T) {
	_, _, prefixes := r17VarsEnv(t)
	cases := []struct {
		cmd  string
		deny bool
	}{
		// cmd /c writes what its echo commands write.
		{`cmd //c "echo del %TMP%\x" | cmd`, true},
		{`cmd < <(cmd //c "echo del %TMP%\x")`, true},
		{`cmd //c "echo hello" | cmd`, false},
		{`cmd //c "echo dir" | cmd`, false},
		{`cmd //c "echo.del %TMP%\x" | cmd`, true},
		{`cmd //c "echo:del %TMP%\x" | cmd`, true},
		{`cmd //c "echo.dir" | cmd`, false},
		{"cmd <<EOF\ncmd /c del %TMP%\\x\nEOF", true},
		// In Git Bash /c is written C:/ and the first cmd also reads its
		// own input; a pipe or <(…) still gives its output to the second.
		{`cmd /c "echo del %TMP%\x" | cmd`, true},
		{`cmd < <(cmd /c "echo del %TMP%\x")`, true},
		{`cmd /c "echo dir" | cmd`, false},
		{`cmd /c "echo del %TMP%\x"`, false},
		{`(cmd /c "echo del %TMP%\x") | cmd`, true},
		{`{ cmd /c "echo del %TMP%\x"; } | cmd`, true},
		{`if true; then cmd /c "echo del %TMP%\x"; fi | cmd`, true},
		{`cmd /c "echo del %TMP%\x" > >(cmd)`, true},
		{`cat <(cmd /c "echo del %TMP%\x") | cmd`, true},
		{`(cmd /c "echo del %TMP%\x"); echo dir | cmd`, false},
		{`{ cmd /c "echo del %TMP%\x"; }; echo dir | cmd`, false},
		{`echo dir > >(cmd /c "echo del %TMP%\x")`, false},
		// A quoted program path with a space is a program cmd runs.
		{`echo 'del %TMP%\x' | cmd //c 'C:\sp ace\cmd.exe'`, true},
		{`echo 'dir' | cmd //c 'C:\sp ace\cmd.exe'`, false},
		// The readings of C:/sp ace/cmd.exe (the program C:/sp, or
		// C:/sp ace/cmd.exe) are other ways one command runs: one is not
		// read as a command before another, so the C: of one reading is not
		// a drive change before the next (cmdLine).
		{`cmd //c 'C:/sp ace/cmd.exe'`, false},
		{`echo 'dir' | cmd //c 'C:/sp ace/cmd.exe'`, false},
		{`echo 'del %TMP%\x' | cmd //c 'C:/sp ace/cmd.exe'`, true},
		{`cmd //c 'C:/sp ace/cmd.exe /c del %TMP%\x'`, true},
		// cmd also runs C:\sp ace\cmd.exe for the unquoted name when C:\sp
		// is no file (checked on Windows 11).
		{`cmd //c 'C:\sp ace\cmd.exe /c del %TMP%\x'`, true},
		{`cmd //c '"C:\sp ace\cmd.exe" /c del %TMP%\x'`, true},
		{`cmd //c 'C:\Program Files\Git\bin\bash.exe -c "rm $(cat f)/x"'`, true},
		{`cmd //c '"C:\Program Files\Git\bin\bash.exe" -c "rm $(cat f)/x"'`, true},
		{`cmd //c 'C:\Program Files\Git\bin\bash.exe -c ls'`, false},
		{`cmd //c 'C:\Program Files\nodejs\npm.cmd install'`, false},
		{`cmd //c 'C:\sp %X%\cmd.exe /c dir'`, true},
		{`cmd //c 'C:\tools\x.exe %USERPROFILE%'`, false},
		{`cmd //c 'C:\Program Files\x.exe %USERPROFILE%'`, false},
		{`cmd //c '"C:\Program Files\x.exe" %USERPROFILE%'`, false},
		{`cmd //c '"C:\sp ace\x.exe" a b'`, false},
		// A variable can hold a quote.
		{`cmd //c 'echo %Q% " & del %TMP%\x'`, true},
		{`cmd //c 'echo "%Q% & del %TMP%\x"'`, true},
		{`cmd //c 'echo "%PATH%" & dir'`, false},
		{`cmd //c 'echo "%PATH%" > out.txt'`, false},
		{`cmd //c 'echo "%USERNAME%" "%COMPUTERNAME%" & ver'`, false},
		// builtin, command and env run the producer.
		{`builtin echo del '%TMP%\x' | cmd`, true},
		{`command echo del '%TMP%\x' | cmd`, true},
		{`env echo del '%TMP%\x' | cmd`, true},
		{`command printf '%s%s%s\n' del ' ' '%TMP%\x' | cmd`, true},
		{`builtin echo dir | cmd`, false},
		{`env printf 'dir\n' | cmd`, false},
		// printf conversions and escapes.
		{`printf '\u0064el %%TMP%%\\x\n' | cmd`, true},
		{`printf 'echo hi \u003e %%TMP%%\\x\n' | cmd`, true},
		{`printf '%.3s%s%s\n' delx ' ' '%TMP%\x' | cmd`, true},
		{`printf '%c%c%c%s%s\n' dx ex lx ' ' '%TMP%\x' | cmd`, true},
		{`printf '%d\n' 5 | cmd`, false},
		{`printf '%x\n' 205 | cmd`, false},
		// The command of a cmd if.
		{`cmd //c 'if 1 == 1 %X% %TMP%\x'`, true},
		{`cmd //c 'if 1 EQU 1 %X% %TMP%\x'`, true},
		{`cmd //c 'if 1== 1 %X% %TMP%\x'`, true},
		{`cmd //c 'if not defined A %X% %TMP%\x'`, true},
		{`cmd //c 'if exist %TMP%\x %X% %TMP%\x'`, true},
		{`cmd //c 'for %i in (del) do if 1==1 %i %TMP%\x'`, true},
		{`cmd //c 'if "%1"=="" echo usage'`, false},
		{`cmd //c 'if exist "%USERPROFILE%\foo" echo yes'`, false},
		{`cmd //c 'if %ERRORLEVEL% NEQ 0 exit /b 1'`, false},
		{`cmd //c 'if /i not "%X%"=="y" goto end'`, false},
		// Their twins: a quoted condition with a mark still lets the
		// command of the if be read.
		{`cmd //c 'if "%1"=="" del %TMP%\x'`, true},
		{`cmd //c 'if /i not "%X%"=="y" del %TMP%\x'`, true},
		{`cmd //c 'if "%1"=="" call,del %TMP%\x'`, true},
		{`cmd //c 'if "%1"=="" bash -c "rm -f %TMP%/x"'`, true},
		{`cmd //c 'if exist "%USERPROFILE%\foo" rm, -f %TMP%\x'`, true},
		// cmd ends the words of if at , ; and = too, and passes over a
		// word of @ alone (Windows 11).
		{`cmd //c 'if,1==1 %X% %TMP%\x'`, true},
		{`cmd //c 'if;1==1 %X% %TMP%\x'`, true},
		{`cmd //c 'if=1==1 %X% %TMP%\x'`, true},
		{`cmd //c 'if 1,==,1 %X% %TMP%\x'`, true},
		{`cmd //c 'if,not,1==2,%X% %TMP%\x'`, true},
		{`cmd //c 'if "a==b" == "a==b" %X% %TMP%\x'`, true},
		{`cmd //c 'for %i in (1) do @ %X% %TMP%\x'`, true},
		{`cmd //c 'if 1==1 @ %X% %TMP%\x'`, true},
		{`cd ~ && cmd //c 'for %i in (1) do @ del,.claude\settings.json'`, true},
		// Forms that ran on Windows 11 (=a==a, a trailing , a block, @@);
		// a===a, "a"=="a"P, 1==1=P and a==a==a ran nothing there.
		{`cmd //c 'if =a==a %X% %TMP%\x'`, true},
		{`cmd //c 'if a==a, %X% %TMP%\x'`, true},
		{`cmd //c 'if a==a (%X% %TMP%\x)'`, true},
		{`cmd //c 'for %i in (1) do @@ %X% %TMP%\x'`, true},
		{`cmd //c 'if 1==1=%X% %TMP%\x'`, true},
		{`cmd //c 'if "a"=="a"%X% %TMP%\x'`, true},
		// An operand glued to == takes a later =, and @( opens a block:
		// each of these ran P on Windows 11.
		{`cmd //c 'if not 1==1=x %X% %TMP%\x'`, true},
		{`cmd //c 'if not x=== %X% %TMP%\x'`, true},
		{`cmd //c 'if not 1 ==1=x %X% %TMP%\x'`, true},
		{`cmd //c 'for %i in (1) do @(%X% %TMP%\x)'`, true},
		{`cmd //c 'if 1==1 @(%X% %TMP%\x)'`, true},
		{`cmd //c 'for %i in (1) do @@(%X% %TMP%\x)'`, true},
		{`cd ~ && cmd //c 'for %i in (1) do @(del .claude\settings.json)'`, true},
		// A word after if or the == of A==B ends at any = unless it is
		// glued to that ==; == before a word is passed over; @ before a
		// condition word is part of it. Each ran P (or x) on Windows 11.
		{`cmd //c 'if 1 == 1==%X% %TMP%\x'`, true},
		{`cmd //c 'if 1 EQU 1==%X% %TMP%\x'`, true},
		{`cmd //c 'if exist .==%X% %TMP%\x'`, true},
		{`cmd //c 'if not 1==1==x %X% %TMP%\x'`, true},
		{`cmd //c 'if==1==1 %X% %TMP%\x'`, true},
		{`cmd //c 'if == 1==1 %X% %TMP%\x'`, true},
		{`cmd //c 'if exist == . %X% %TMP%\x'`, true},
		{`cmd //c 'if 1== === 1 %X% %TMP%\x'`, true},
		{`cmd //c 'for %i in (1) do==if 1==1 %X% %TMP%\x'`, true},
		{`cmd //c 'if @not == @not %X% %TMP%\x'`, true},
		{`cmd //c 'if @/i == @/i %X% %TMP%\x'`, true},
		{`cmd //c 'if @exist == @exist %X% %TMP%\x'`, true},
		{`cd ~ && cmd //c 'if exist .==del .claude\settings.json'`, true},
		// A ( in the condition of an if is text, not a block, and a ) in
		// the words of a command closes an open block: each ran P on
		// Windows 11, and if 1==1 echo (P) only wrote (P).
		{`cmd //c 'if not (a)==rem %X% %TMP%\x'`, true},
		{`cmd //c 'if (rem==(rem %X% %TMP%\x'`, true},
		{`cmd //c 'if not exist (rem %X% %TMP%\x'`, true},
		{`cmd //c 'if not defined (rem %X% %TMP%\x'`, true},
		{`cmd //c 'if not 1 EQU (rem %X% %TMP%\x'`, true},
		{`cmd //c 'for %i in (1) do if not (a)==rem %X% %TMP%\x'`, true},
		{`cmd //c 'if (a)==(a) %X% %TMP%\x'`, true},
		{`cmd //c 'if not (a)==(b) (%X% %TMP%\x)'`, true},
		{`cmd //c '(echo (a) & %X% %TMP%\x)'`, true},
		{`cd ~ && cmd //c 'if not (a)==rem del .claude\settings.json'`, true},
		// cmd ends a word at any space character (form feed, vertical
		// tab, U+00A0, U+3000 ran P or deleted F on Windows 11).
		{"cd ~ && cmd //c 'del\f.claude\\settings.json'", true},
		{"cd ~ && cmd //c 'del\u00a0.claude\\settings.json'", true},
		{"cmd //c 'if 1==1\f%X% %TMP%\\x'", true},
		{"cmd //c 'if %A%==%A%\v%X% %TMP%\\x'", true},
		{"cmd //c 'if %A%==%A%\u3000%X% %TMP%\\x'", true},
		{"cmd //c 'echo\u00a0hi'", false},
		{"cmd //c 'if 1==1\fecho yes'", false},
		{`cmd //c 'if 1 == 1==x echo differ'`, false},
		{`cmd //c 'if==1==1 echo same'`, false},
		{`cmd //c 'for %i in (1) do @(echo %i)'`, false},
		{`cmd //c 'if not 1==1=x echo differ'`, false},
		{`cmd //c 'if =a==a echo ok'`, false},
		{`cmd //c 'if,1==1 echo yes'`, false},
		{`cmd //c 'if "a==b" == "a==b" echo same'`, false},
		{`cmd //c 'for %i in (1) do @ echo %i'`, false},
		// Outside a condition a program name with a mark is a program
		// the check cannot know.
		{`cmd //c 'foo\"%X%\" a'`, true},
		{`cmd //c 'call foo\"%X%\" a'`, true},
		{`cmd //c 'if defined X echo %X%'`, false},
		{`cmd //c 'if 1==1 (echo a) else (echo b)'`, false},
		{`cmd //c 'for %i in (a b) do if %i==a echo %i'`, false},
		// set on the input gives the value to later lines.
		{`{ echo 'set X=^> %TMP%\x'; echo 'echo hi %X%'; } | cmd`, true},
		{`{ echo 'set "X=& del %TMP%\x"'; echo 'echo %X%'; } | cmd`, true},
		{`{ echo 'set X=1'; echo 'echo %X%'; } | cmd`, false},
		// A comma before the redirected file.
		{`cmd //c 'echo hi >, %TMP%\x'`, true},
		{`cmd //c 'echo hi >, out.txt'`, false},
		{`cmd //c "echo a | findstr a"`, false},
		{`cmd //c "dir | findstr /i ^"foo bar^""`, false},
		{`echo 'echo a | echo b | echo c' | cmd`, false},
	}
	for _, c := range cases {
		r17VarsCheck(t, prefixes, c.cmd, c.deny)
	}
}

// wsl --cd DIR and wsl ~ run the command in DIR or in the home folder.
func TestProtectLaunchersWslCd(t *testing.T) {
	_, _, prefixes := r17VarsEnv(t)
	cases := []struct {
		cmd  string
		deny bool
	}{
		{`wsl --cd ~ rm .claude/settings.json`, true},
		{`wsl ~ rm .claude/settings.json`, true},
		{`wsl -d U ~ rm .claude/settings.json`, true},
		{`wsl ~ -e rm .claude/settings.json`, true},
		{`wsl --cd ~/.claude rm settings.json`, true},
		{`wsl --cd ~ -- rm .claude/settings.json`, true},
		{`echo 'rm .claude/settings.json' | wsl ~`, true},
		{`echo 'rm settings.json' | wsl --cd ~/.claude`, true},
		{`wsl --cd ~ ls`, false},
		{`wsl ~ ls -la`, false},
		{`wsl ~`, false},
		{`echo ls | wsl ~`, false},
		{`wsl --cd ~/proj make`, false},
		{`wsl --cd /tmp rm x`, false},
	}
	for _, c := range cases {
		r17VarsCheck(t, prefixes, c.cmd, c.deny)
	}
}

// In a wsl distribution /mnt/<letter> is the Windows drive: wslTexts
// reads each text also with the drive path, so the path names the same
// file as its Windows form. /mnt/cx is not a drive.
func TestWslTextsMountDrive(t *testing.T) {
	for _, c := range []struct {
		space bool
		ws    []string
		want  []string
	}{
		{true, []string{"rm", "/mnt/c/Users/u/x"}, []string{"rm /mnt/c/Users/u/x", "rm C:/Users/u/x"}},
		{true, []string{"cd", "/mnt/d"}, []string{"cd /mnt/d", "cd D:/"}},
		{false, []string{"rm", "/mnt/c/a b"}, []string{"'rm' '/mnt/c/a b'", "'rm' 'C:/a b'"}},
		{true, []string{"rm", "/mnt/cx/y"}, []string{"rm /mnt/cx/y"}},
		{true, []string{"rm", "/mnt//c/Users/u/x"}, []string{"rm /mnt//c/Users/u/x", "rm C:/Users/u/x"}},
		{true, []string{"rm", "//mnt/./c//Users"}, []string{"rm //mnt/./c//Users", "rm C://Users"}},
		{true, []string{"rm", "/mnt/./cx/y"}, []string{"rm /mnt/./cx/y"}},
		{true, []string{"rm", "/xmnt/c/y"}, []string{"rm /xmnt/c/y"}},
	} {
		got, ok := wslTexts(c.space)(c.ws)
		if !ok || strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("wslTexts(%v)(%q) = %q, %v; want %q", c.space, c.ws, got, ok, c.want)
		}
	}
}

// wsl --cd DIR, and ~ before the command, run the command in DIR: wslRest
// reads its text after cd DIR. With no command the shell reads standard
// input.
func TestWslRestCd(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want string // the texts, or "stdin"
	}{
		{[]string{"--cd", "~", "rm", "x"}, "cd ~ && rm x"},
		{[]string{"~", "rm", "x"}, "cd ~ && rm x"},
		{[]string{"--cd", "~/a b", "rm", "x"}, "cd ~/'a b' && rm x"},
		{[]string{"--cd", "/tmp", "-e", "rm", "x"}, "cd '/tmp' && 'rm' 'x'"},
		{[]string{"-d", "U", "--cd", "/mnt/c", "--", "rm", "x"}, "cd '/mnt/c' && rm x|cd 'C:/' && rm x"},
		{[]string{"rm", "x"}, "rm x"},
		{[]string{"~"}, "stdin"},
		{[]string{"--cd", "~"}, "stdin"},
	} {
		texts := wslRest(c.argv, 0)
		if len(texts) != 1 {
			t.Errorf("wslRest(%q) = %d texts", c.argv, len(texts))
			continue
		}
		var got string
		if wt := texts[0]; wt.stdin {
			got = "stdin"
		} else {
			ts, ok := wt.read(c.argv[wt.i : wt.i+wt.n])
			if !ok {
				t.Errorf("wslRest(%q): read failed", c.argv)
			}
			got = strings.Join(ts, "|")
		}
		if got != c.want {
			t.Errorf("wslRest(%q) = %q, want %q", c.argv, got, c.want)
		}
	}
}

// Git Bash gives a Windows program //c as the switch /c: on Windows the
// word names neither the drive C: (/c/x) nor a network host (//host/share).
func TestGitBashSwitchWord(t *testing.T) {
	withNetWindows(t, true)
	for in, want := range map[string]string{"//c": "/c", "//wait": "/wait", "//srv/share": "/UNC/srv/share"} {
		if got := netInternal(in); got != want {
			t.Errorf("netInternal(%q) = %q, want %q", in, got, want)
		}
	}
	for _, f := range windowsRootedForms("/c", false) {
		if strings.HasPrefix(strings.ToUpper(f), "C:") && len(f) <= 3 {
			t.Errorf("windowsRootedForms(/c, false) has the drive form %q", f)
		}
	}
	if forms := windowsRootedForms("/c/x", true); !slices.Contains(forms, filepath.Clean("C:/x")) {
		t.Errorf("windowsRootedForms(/c/x, true) = %q, want the drive form C:/x", forms)
	}
}

// programName reads the program of a word as Windows and macOS find it;
// a shell builtin keeps its exact name, in which the case counts: R (the R
// language) is not the zsh builtin r.
func TestProgramName(t *testing.T) {
	for in, want := range map[string]string{
		"bash":                              "bash",
		"/usr/bin/bash":                     "bash",
		"bash.exe":                          "bash",
		"BASH.EXE":                          "bash",
		`C:\Program Files\Git\bin\bash.exe`: "bash",
		"C:/Windows/System32/cmd.exe":       "cmd",
		"exe":                               "exe",
	} {
		if got := programName(in); got != want {
			t.Errorf("programName(%q) = %q, want %q", in, got, want)
		}
	}
	for _, cmd := range []string{`R --version`, `R -e 'print(1)'`, `EVAL 'echo x'`, `TRAP 'x' EXIT`} {
		toks := tokenizeShellZsh(cmd)
		if runs := commandRuns(stripCommandPrefix(commandWords(toks))); len(runs) != 0 {
			t.Errorf("%q: commandRuns = %+v, want none", cmd, runs)
		}
	}
}

// TestWinAttrChanges checks which forms of the Windows access, attribute,
// compression and encryption programs change the files they name.
func TestWinAttrChanges(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{`icacls F`, false},
		{`icacls F /T /C /L /Q`, false},
		{`icacls F //t //c`, false},
		{`icacls F /grant Everyone:F`, true},
		{`icacls F //grant:r Everyone:F`, true},
		{`icacls F /save out`, true},
		{`icacls F /RESET`, true},
		{`cacls F /t`, false},
		{`cacls F /e /g Everyone:F`, true},
		{`attrib F`, false},
		{`attrib F /s /d`, false},
		{`attrib +r F`, true},
		{`attrib -h F`, true},
		{`attrib +R F //s`, true},
		{`compact F`, false},
		{`compact /s:dir /a /q`, false},
		{`compact /c F`, true},
		{`compact /u /s:dir`, true},
		{`cipher /s:dir`, false},
		{`cipher /e F`, true},
		{`cipher /w:dir`, true},
	} {
		f := strings.Fields(c.cmd)
		if got := isMutatingProg(f[0], f); got != c.want {
			t.Errorf("%q: isMutatingProg = %v, want %v", c.cmd, got, c.want)
		}
	}
	for _, p := range []string{"takeown", "fsutil"} {
		if !isMutatingProg(p, []string{p, "/f", "F"}) {
			t.Errorf("%s: isMutatingProg = false, want true", p)
		}
	}
}
