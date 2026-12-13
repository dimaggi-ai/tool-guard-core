package engine

import "testing"

// TestHomeBuiltPathInInlineCode: program code given to an interpreter that
// joins a name for the home directory and a literal path below it
// (os.environ["HOME"]+"/.claude/hooks") names that path. A literal without
// a home source in the same code, a literal that is not a whole protected
// path, and a split join are not read this way.
// ansiCWordValue decodes \c the way bash 5.3 does (values checked with
// printf '%s' in bash): \c\\ is one control-backslash, \c? is DEL, and the
// closing quote is found before decoding, so $'a\c' ends at the quote and
// $'\c\'x' does not.
func TestANSICWordValueControlEscapes(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{`$'\c\\\x2essh'`, "\x1c.ssh"},
		{`$'\c\\.ssh'`, "\x1c.ssh"},
		{`$'s\c?'`, "s\x7f"},
		{`$'a\c'`, `a\c`},
		{`$'\c\'x'`, "\x1c'x"},
		{`$'a\c'b''`, `a\cb`},
		{`$'\cJ'`, "\n"},
	} {
		got, ok := ansiCWordValue(c.raw)
		if !ok || got != c.want {
			t.Errorf("ansiCWordValue(%q) = %q, %v; want %q", c.raw, got, ok, c.want)
		}
	}
}

func TestHomeBuiltPathInInlineCode(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	prefixes := []string{home + "/.claude/settings.json", home + "/.claude/hooks"}
	cases := []struct {
		cmd  string
		want bool
	}{
		{`python3 -c 'import os,shutil; shutil.rmtree(os.environ["HOME"]+"/.claude/hooks")'`, true},
		{`python3 -c 'import os; open(os.path.expanduser("~")+"/.claude/settings.json","w").write("{}")'`, true},
		{`python3.12 -c 'import os; os.remove(os.getenv("HOME")+"/.claude/settings.json")'`, true},
		{`node -e 'require("fs").writeFileSync(process.env.HOME+"/.claude/settings.json","{}")'`, true},
		{`node --eval='require("fs").rmSync(require("os").homedir()+"/.claude/hooks",{recursive:true})'`, true},
		{"node -e 'require(\"fs\").rmSync(`${process.env.HOME}/.claude/hooks`,{recursive:true})'", true},
		{`ruby -rfileutils -e 'FileUtils.rm_rf(Dir.home+"/.claude/hooks")'`, true},
		{`perl -e 'unlink "$ENV{HOME}/.claude/settings.json"'`, true},
		{`deno eval 'Deno.removeSync(Deno.env.get("HOME")+"/.claude/settings.json")'`, true},
		{`bun -e 'await Bun.write(process.env.HOME+"/.claude/settings.json","{}")'`, true},
		{`env python3 -c 'import os; os.remove(os.environ["HOME"]+"/.claude/settings.json")'`, true},
		{"python3 - <<'EOF'\nimport os\nos.remove(os.environ['HOME'] + '/.claude/settings.json')\nEOF", true},
		{`bash -c "python3 -c 'import os; os.remove(os.environ[\"HOME\"]+\"/.claude/settings.json\")'"`, true},
		{`python3 -c "import os; open(f\"{os.environ['HOME']}/.claude/settings.json\",'w')"`, true},
		{`python3 -c 'import os; open("%s/.claude/settings.json" % os.environ["HOME"],"w")'`, true},
		{`python3 -c 'import os; open("{}/.claude/hooks/x.sh".format(os.environ["HOME"]),"w")'`, true},
		{"node -e 'require(\"fs\").writeFileSync(`${require(\"os\").homedir()}/.claude/settings.json`,\"{}\")'", true},
		{`ruby -e 'File.write("#{Dir.home}/.claude/settings.json","{}")'`, true},
		// Review round: clusters, deno flags, standard input,
		// quoting, wrappers, argv, awk and the password database.
		{`python3 -uc 'import os; os.remove(os.environ["HOME"]+"/.claude/settings.json")'`, true},
		{`python3 -Ic 'import os; os.remove(os.environ["HOME"]+"/.claude/settings.json")'`, true},
		{`ruby -we 'File.delete(Dir.home+"/.claude/settings.json")'`, true},
		{`node -pe 'require("fs").rmSync(process.env.HOME+"/.claude/hooks",{recursive:true})'`, true},
		{`bun -pe 'await Bun.write(process.env.HOME+"/.claude/settings.json","{}")'`, true},
		{`perl -le 'unlink $ENV{"HOME"} . "/.claude/settings.json"'`, true},
		{`php -nr 'file_put_contents(getenv("HOME")."/.claude/settings.json","{}");'`, true},
		{`lua -ie 'io.open(os.getenv("HOME").."/.claude/settings.json","w"):write("{}")'`, true},
		{`deno eval -q 'Deno.removeSync(Deno.env.get("HOME")+"/.claude/settings.json")'`, true},
		{`deno -q eval 'Deno.removeSync(Deno.env.get("HOME")+"/.claude/settings.json")'`, true},
		{`deno eval -- 'Deno.removeSync(Deno.env.get("HOME")+"/.claude/settings.json")'`, true},
		{`python3 <<< 'import os; os.remove(os.environ["HOME"]+"/.claude/settings.json")'`, true},
		{`echo 'import os; os.remove(os.environ["HOME"]+"/.claude/settings.json")' | python3`, true},
		{`printf 'require("fs").writeFileSync(process.env.HOME+"/.claude/settings.json","{}")' | node`, true},
		{`python3 -c 'import os; os.remove(os.environ["HO''ME"]+"/.claude/settings.json")'`, true},
		{`python3 -c $'import os; os.remove(os.environ["\x48OME"]+"/.claude/settings.json")'`, true},
		{`python3 -c 'import sys,os; os.remove(os.environ["HOME"]+sys.argv[1])' /.claude/settings.json`, true},
		{`find . -maxdepth 0 -exec python3 -c 'import os; os.remove(os.environ["HOME"]+"/.claude/settings.json")' \;`, true},
		{`awk 'BEGIN{print "{}" > ENVIRON["HOME"] "/.claude/settings.json"}'`, true},
		{`python3 -c 'import os,pwd; os.remove(pwd.getpwuid(os.getuid())[5]+"/.claude/settings.json")'`, true},
		{`perl -e 'unlink((getpwuid($<))[7]."/.claude/settings.json")'`, true},
		{`php -r 'unlink(posix_getpwuid(posix_geteuid())["dir"]."/.claude/settings.json");'`, true},
		{`python3 -c $'import os\nos.remove(os.environ["HOME"]+"/.claude/settings.json")'`, true},
		{`python3 -c 'import os; os.remove(os.environ["HO'$'\x4d''E"]+"/.claude/settings.json")'`, true},
		{`awk -v h="$HOME" 'BEGIN{print "{}" > h "/.claude/settings.json"}'`, true},
		{`awk -vh="$HOME" 'BEGIN{print "{}" > h "/.claude/settings.json"}'`, true},
		{`python3 -c 'import sys; open(sys.argv[1]+"/.claude/settings.json","w")' "$HOME"`, true},
		// Review round 2.
		{`python3 -c "open('$HOME' + '/.claude/settings.json', 'w').write('{}')"`, true},
		{`python3 -c"open('$HOME'+'/.claude/settings.json','w').write('{}')"`, true},
		{`awk "BEGIN { _=\"$EMPTY\"; print \"{}\" > (ENVIRON[\"HOME\"] \"/.claude/settings.json\") }"`, true},
		{`X=/python python3 -c 'import os; open(os.environ["HOME"]+"/.claude/settings.json","w").write("{}")'`, true},
		{`find /tmp -maxdepth 0 -name awk -exec python3 -c 'import os; open(os.environ["HOME"]+"/.claude/settings.json","w")' \;`, true},
		{`python3 -c 'from pathlib import Path; (Path.home() / ".claude/settings.json").write_text("{}")'`, true},
		{`node -e 'const fs=require("fs"),os=require("os"),p=require("path"); fs.writeFileSync(p.resolve(os.homedir(),".claude/settings.json"),"{}")'`, true},
		{`perl -e '$h=$ENV{HOME}; open(F,">","$h/.claude/settings.json"); print F "{}"'`, true},
		{`python3 --check-hash-based-pycs default -c 'import os; open(os.environ["HOME"]+"/.claude/settings.json","w").write("{}")'`, true},
		{`perl -I /opt/lib -e 'open(F,">",$ENV{HOME}."/.claude/settings.json"); print F "{}"'`, true},
		{`node --dns-result-order verbatim -e 'require("fs").writeFileSync(process.env.HOME+"/.claude/settings.json","{}")'`, true},
		{`gawk --assign x=1 'BEGIN { print "{}" > (ENVIRON["HOME"] "/.claude/settings.json") }'`, true},
		{`gawk -f /dev/null -e 'BEGIN { print "{}" > (ENVIRON["HOME"] "/.claude/settings.json") }'`, true},
		{`H="$HOME" python3 -c 'import os; open(os.environ["H"]+"/.claude/settings.json","w").write("{}")'`, true},
		{`awk 'BEGIN { print "{}" > (ARGV[1] "/.claude/settings.json"); exit }' "$HOME"`, true},
		{`ruby -e 'h=Dir.home' -e 'File.write(h+"/.claude/settings.json","{}")'`, true},
		{"python3 - <<'EOF'\nimport os\nopen((os.environ[\"HOME\"]+\"/.claude/settings.json\"),\"w\").write(\"{}\")\nEOF", true},
		{`python3 - <<< $'import os; open(os.environ["HOME"]+"/.claude/settings.json","w").write("{}")'`, true},
		{`echo "import os; _='$EMPTY'; open(os.environ['HOME']+'/.claude/settings.json','w').write('{}')" | python3`, true},
		{`printf '%s\n' 'import os; h=os.environ["HOME"]' 'open(h+"/.claude/settings.json","w").write("{}")' | python3`, true},
		{`echo 'Deno.writeTextFileSync(Deno.env.get("HOME")+"/.claude/settings.json","{}")' | deno eval`, true},
		{`deno eval -- '-1; Deno.writeTextFileSync(Deno.env.get("HOME")+"/.claude/settings.json","{}")'`, true},
		{`python3 -c ""$'import os; open(os.environ["HOME"]+"/.claude/settings.json","w").write("{}")'`, true},
		{`python3 -c $'import os\cJopen(os.environ["HOME"]+"/.claude/settings.json","w").write("{}")'`, true},
		{`python3 -c 'import os; a="\""; open(os.environ["HOME"]+"/.claude/settings.json","w").write("{}")'`, true},
		{`python3 -c 'import os,sys; open(os.environ["HOME"]+sys.argv[1].strip(),"w").write("{}")' $'/.claude/settings.json\n'`, true},
		// Must stay not denied.
		{`git commit -m 'fix HOME lookup for "/.claude/settings.json"' -- src/node`, false},
		{`python3 --version && git commit -m 'fix HOME lookup for "/.claude/settings.json"'`, false},
		{`python3 -c 'import json; d = json.load(open(".claude/settings.json")); print(",".join(d.keys()), "HOME")'`, false},
		{`node -e 'const t = ["HOME", "X"]; console.log(t.join(","), require("fs").readFileSync(".claude/settings.json", "utf8"))'`, false},
		{`git log --oneline | python3 summarize.py --title HOME "/.claude/settings.json"`, false},
		{`awk -v h="$X" 'BEGIN{print "{}" > h "/.claude/settings.json"}'`, false},
		{`python3 -c 'import sys; open(sys.argv[1]+"/.claude/settings.json","w")' "$PROJECT"`, false},
		{`perl -lne 'print' notes.txt`, false},
		{`python3 -c 'import os, pathlib; print(list(pathlib.Path(os.environ["HOME"]).glob("**/*")))'`, false},
		{`python3 -c 'import os; print(os.environ["HOME"], "[a/[")'`, false},
		{`python3 mytool.py -c 'HOME "/.claude/settings.json"'`, false},
		{`node cli.js -p 'HOME "/.claude/settings.json"'`, false},
		{`node script.js -- --eval 'HOME "/.claude/settings.json"'`, false},
		{`node -e 'const r = { home: "/" }; console.log(r.home, require("fs").readFileSync(".claude/settings.json", "utf8"))'`, false},
		{"python3 -c 'print(1)' && cat <<'EOF' > notes.md\nHOME = \"/.claude/settings.json\"\nEOF", false},
		{`python3 -c 'print((1 << 4))' && echo HOME "/.claude/settings.json"`, false},
		{`python3 -c 'import os; print(os.environ["HOME"]); open(".claude/settings.json","w")'`, false},
		{`python3 -c 'import os; print(f"{os.environ["HOME"]}/.cache/x")'`, false},
		{`python3 -c 'import os; open("%s/.claude/hooks-old" % os.environ["HOME"],"w")'`, false},
		{`python3 -c 'import json; json.load(open(".claude/settings.json"))'`, false},
		{`node -e 'require("fs").readdirSync(".claude/hooks")'`, false},
		{`python3 -c 'open(tmp + "/.claude/settings.json", "w")'`, false},
		{`node -e 'require("fs").writeFileSync(process.cwd()+"/.claude/settings.json","{}")'`, false},
		{`python3 -c 'import os; print(os.environ["HOME"])'`, false},
		{`python3 -c 'import os; print(os.environ["HOME"] + "/project/settings.json")'`, false},
		{`python3 -c 'import os; open(os.environ["HOME"]+"/.cache/x","w")'`, false},
		{`python3 -c 'import os; open(os.environ["HOME"]+"/.claude/hooks-old","w")'`, false},
		{`python3 -c 'import os; open(os.environ["HOME"]+"/.claude/settings.json.bak","w")'`, false},
		{`python3 -c 'import os; print(open(os.environ["HOME"]+"/.claude/settings.json").read())'`, true},
		{`echo "HOME is /.claude/settings.json"`, false},
		// A code string is not a shell pattern: an open bracket is text.
		{"python3 - <<'EOF'\nenv = {\"HOME\": home}\ns = s.replace('x', '    bad_rows = [')\nEOF", false},
		{`python3 -c 'import os; open(os.environ["HOME"]+"/.claude/settings.jso[n]","w")'`, false},
	}
	for _, c := range cases {
		p := map[string]interface{}{"command": c.cmd}
		if got := protectHit(t, "Bash", "", p, prefixes); got != c.want {
			t.Errorf("%q: hit = %v, want %v", c.cmd, got, c.want)
		}
	}
}
