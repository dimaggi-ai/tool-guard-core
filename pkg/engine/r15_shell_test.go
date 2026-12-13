package engine

import "testing"

// r15Rows checks each command's guard verdict. A row that hides a payload
// must get at least its flat twin's verdict (deny) or ask; a benign twin
// must stay allowed.
func r15Rows(t *testing.T, rows []struct{ cmd, want string }) {
	t.Helper()
	cwd := t.TempDir()
	for _, flat := range []string{`mkfs.ext4 /dev/sda1`, `git push --force origin main`} {
		if got, _ := ClassifyGuardCommand(flat, cwd); got != "deny" {
			t.Fatalf("flat twin %q -> %s, want deny", flat, got)
		}
	}
	for _, r := range rows {
		if got, why := ClassifyGuardCommand(r.cmd, cwd); got != r.want {
			t.Errorf("%q -> %s (%s), want %s", r.cmd, got, why, r.want)
		}
	}
}

// TestR15IFSSplitting: an unquoted expansion of IFS splits a word at the
// IFS characters, so mkfs.ext4${IFS}/dev/sda1 runs mkfs.ext4 with the
// argument /dev/sda1. The tokenizer splits words at IFS as the shell
// does, with the IFS value the text assigns; an IFS value it cannot read
// asks. A program word that holds an expansion the guard cannot read
// next to literal text asks: the guard does not know which program runs.
func TestR15IFSSplitting(t *testing.T) {
	r15Rows(t, []struct{ cmd, want string }{
		{`mkfs.ext4${IFS}/dev/sda1`, "deny"},
		{`mkfs.ext4$IFS/dev/sda1`, "deny"},
		{`git${IFS}push${IFS}--force${IFS}origin${IFS}main`, "deny"},
		{`git push${IFS}--force origin main`, "deny"},
		{`git push$IFS-f$IFS origin main`, "deny"},
		{`mkfs.ext4${IFS:0:1}/dev/sda1`, "deny"},
		{`mkfs.ext4${IFS%?}/dev/sda1`, "deny"},
		{`mkfs.ext4${IFS::1}/dev/sda1`, "deny"},
		{`rm${IFS}-rf${IFS}/`, "deny"},
		{`IFS=,; mkfs.ext4${IFS}/dev/sda1`, "deny"},
		{`bash -c 'mkfs.ext4${IFS}/dev/sda1'`, "deny"},
		{`r${x}m -rf /`, "deny"},
		{`IFS=,; mkfs.ext4${IFS%?}/dev/sda1`, "ask"},
		{`IFS=$(cat f); mkfs.ext4${IFS}/dev/sda1`, "ask"},
		{`x=" "; mkfs.ext4${x}/dev/sda1`, "ask"},
		{`$(echo r)m -rf /`, "ask"},

		{`echo "a${IFS}b"`, "allow"},
		{`IFS=, read -r a b <<< "x,y"`, "allow"},
		{`while IFS= read -r line; do echo "$line"; done < f`, "allow"},
		{`echo a${IFS}b`, "allow"},
		{`x=a${IFS}b`, "allow"},
		{`$HOME/bin/tool --help`, "allow"},
		{`"$VIRTUAL_ENV/bin/python" -m pytest`, "allow"},
		{`IFS=$'\n'; for f in $(ls); do echo "$f"; done`, "allow"},
		{`printf '%s\n' "${arr[@]}"`, "allow"},
	})
}

// TestR15PromptExpansion: bash expands PS0, PS1, PS2 and PS4 and runs
// PROMPT_COMMAND; ${x@P} expands x as a prompt; compgen -C, complete -C
// and bind -x run their text; zsh runs the substitutions of ${(e)x}, and
// of print -P and ${(%%)x} when PROMPT_SUBST is set, which a startup file
// may do. One (%) expands only % escapes. Each sink reads its value with
// the variable model of the guard flow; a value it cannot read asks.
// ${x@E} expands only backslash escapes and stays allowed.
func TestR15PromptExpansion(t *testing.T) {
	r15Rows(t, []struct{ cmd, want string }{
		{`PS4='$(mkfs.ext4 /dev/sda1)' bash -x -c ':'`, "deny"},
		{`PS4='$(mkfs.ext4 /dev/sda1)'; set -x; :`, "deny"},
		{`export PS4='$(mkfs.ext4 /dev/sda1)'; bash -x -c :`, "deny"},
		{`declare -x PS4='` + "`mkfs.ext4 /dev/sda1`" + `'; bash -x -c :`, "deny"},
		{`env PS4='$(mkfs.ext4 /dev/sda1)' bash -x -c :`, "deny"},
		{`PS0='$(mkfs.ext4 /dev/sda1)' bash -i`, "deny"},
		{`PROMPT_COMMAND='mkfs.ext4 /dev/sda1' bash -i`, "deny"},
		{`x='$(mkfs.ext4 /dev/sda1)'; echo "${x@P}"`, "deny"},
		{`compgen -C 'mkfs.ext4 /dev/sda1' x`, "deny"},
		{`complete -C 'mkfs.ext4 /dev/sda1' cmd`, "deny"},
		{`bind -x '"\C-x": mkfs.ext4 /dev/sda1'`, "deny"},
		{`compgen -W '$(mkfs.ext4 /dev/sda1)' x`, "deny"},
		{`x='$(mkfs.ext4 /dev/sda1)'; echo ${(e)x}`, "deny"},
		{`x='$(mkfs.ext4 /dev/sda1)'; echo ${(%%)x}`, "deny"},
		{`setopt PROMPT_SUBST; print -P '$(mkfs.ext4 /dev/sda1)'`, "deny"},
		{`echo "${PS1@P}"`, "ask"},
		{`echo "${!x@P}"`, "ask"},

		{`x='$(mkfs.ext4 /dev/sda1)'; echo "${x@E}"`, "allow"},
		{`x='$(date)'; echo "${x@Q}"`, "allow"},
		{`x='$(mkfs.ext4 /dev/sda1)'; echo ${(%)x}`, "allow"},
		{`print -P '%~ $ '`, "allow"},
		{`PS4='+ ' bash -x script.sh`, "allow"},
		{`PS1='\u@\h$ '`, "allow"},
		{`export PS1='$(git branch --show-current) $ '`, "allow"},
		{`compgen -c git`, "allow"},
		{`complete -F _git git`, "allow"},
	})
}

// TestR15WrapperOptions: programs with an option or an argument that runs
// a command or a shell text. The wrapper table holds each one's grammar
// (shell_wrappers.go), and the readers of tmux commands, ssh options, fzf
// bindings, gdb commands, Tcl scripts and make statements find the texts
// they run (shell_wrapper_langs.go).
func TestR15WrapperOptions(t *testing.T) {
	r15Rows(t, []struct{ cmd, want string }{
		// fd -x CMD ARGS ; may repeat.
		{`fd -x mkfs.ext4 /dev/sda1`, "deny"},
		{`fd --exec mkfs.ext4 /dev/sda1`, "deny"},
		{`fd -X mkfs.ext4 /dev/sda1`, "deny"},
		{`fd --exec-batch mkfs.ext4 /dev/sda1`, "deny"},
		{`fd -x echo a \; -x mkfs.ext4 /dev/sda1`, "deny"},
		{`fd . -x sh -c 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`fd -x wc -l`, "allow"},
		{`fd -e go -x gofmt -l`, "allow"},
		{`fd -e rs -X rustfmt`, "allow"},
		{`fd -t f -x chmod 644`, "allow"},

		// tmux: commands that run shell texts, command strings, send-keys.
		{`tmux new-session -d 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`tmux new-sess -d 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`tmux new-window mkfs.ext4 /dev/sda1`, "deny"},
		{`tmux splitw 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`tmux run-shell 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`tmux run -C 'run "mkfs.ext4 /dev/sda1"'`, "deny"},
		{`tmux if-shell 'mkfs.ext4 /dev/sda1' ''`, "deny"},
		{`tmux if 'true' 'run "mkfs.ext4 /dev/sda1"'`, "deny"},
		{`tmux bind x run 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`tmux set -g default-command 'mkfs.ext4 /dev/sda1' \; neww`, "deny"},
		{`tmux set-hook -g after-new-window 'run "mkfs.ext4 /dev/sda1"'`, "deny"},
		{`tmux display -p '#(mkfs.ext4 /dev/sda1)'`, "deny"},
		{`tmux send-keys 'mkfs.ext4 /dev/sda1' Enter`, "deny"},
		{`tmux new -d -s x \; send-keys 'git push --force origin main' C-m`, "deny"},
		{`tmux new -d -s x\; send 'mkfs.ext4 /dev/sda1' Enter`, "deny"},
		{`tmux send-keys -l 'git push --force origin main' \; send-keys Enter`, "deny"},
		{`tmux send-keys "$X" Enter`, "ask"},
		{`tmux new-session -d -s dev`, "allow"},
		{`tmux new -s dev -d 'npm run dev'`, "allow"},
		{`tmux send-keys 'make test' Enter`, "allow"},
		{`tmux send-keys -t dev 'npm test' C-m`, "allow"},
		{`tmux send-keys -t dev C-c`, "allow"},
		{`tmux attach -t dev`, "allow"},
		{`tmux split-window -h`, "allow"},
		{`tmux set -g mouse on`, "allow"},
		{`tmux display -p '#{session_name}'`, "allow"},
		{`tmux if-shell 'test -f x' 'display hi'`, "allow"},
		{`tmux ls`, "allow"},

		// ssh, scp, sftp, rsync.
		{`ssh -o ProxyCommand='mkfs.ext4 /dev/sda1' h`, "deny"},
		{`ssh -o 'ProxyCommand mkfs.ext4 /dev/sda1' h`, "deny"},
		{`ssh -oProxyCommand=mkfs.ext4\ /dev/sda1 h`, "deny"},
		{`ssh -o proxycommand=mkfs.ext4\ /dev/sda1 h`, "deny"},
		{`ssh -o LocalCommand='mkfs.ext4 /dev/sda1' -o PermitLocalCommand=yes h`, "deny"},
		{`ssh -o KnownHostsCommand='mkfs.ext4 /dev/sda1' h`, "deny"},
		{`ssh -o "$OPT" h`, "ask"},
		{`scp -S mkfs.ext4 a h:b`, "deny"},
		{`sftp -D 'mkfs.ext4 /dev/sda1' h`, "deny"},
		{`rsync -e 'mkfs.ext4 /dev/sda1' a h:b`, "deny"},
		{`rsync --rsh='mkfs.ext4 /dev/sda1' a h:b`, "deny"},
		{`rsync --rsync-path='mkfs.ext4 /dev/sda1' a h:b`, "deny"},
		{`ssh -o ProxyCommand='ssh -W %h:%p bastion' h`, "allow"},
		{`ssh -o StrictHostKeyChecking=no h`, "allow"},
		{`ssh -i key -p 22 h`, "allow"},
		{`ssh h uptime`, "allow"},
		{`rsync -e 'ssh -p 2222' a h:b`, "allow"},
		{`rsync -a -e ssh src h:dst`, "allow"},
		{`rsync -avz --delete src/ h:dst/`, "allow"},
		{`scp -P 2222 a h:b`, "allow"},

		// screen, man, expect.
		{`screen -dm mkfs.ext4 /dev/sda1`, "deny"},
		{`screen -dmS x mkfs.ext4 /dev/sda1`, "deny"},
		{`screen -dm sh -c 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`man -P 'mkfs.ext4 /dev/sda1' ls`, "deny"},
		{`man --html='mkfs.ext4 /dev/sda1' ls`, "deny"},
		{`man -H'mkfs.ext4 /dev/sda1' ls`, "deny"},
		{`expect -c 'spawn mkfs.ext4 /dev/sda1'`, "deny"},
		{`expect -c 'exec mkfs.ext4 /dev/sda1'`, "deny"},
		{`expect -c 'system mkfs.ext4 /dev/sda1'`, "deny"},
		{`expect -c 'open "|mkfs.ext4 /dev/sda1"'`, "deny"},
		{`expect -c 'spawn sh -c "mkfs.ext4 /dev/sda1"'`, "deny"},
		{`expect -c 'expect x {exec mkfs.ext4 /dev/sda1}'`, "deny"},
		{`expect -c 'set c [exec mkfs.ext4 /dev/sda1]'`, "deny"},
		{`expect -c 'set x 1; eval $x'`, "ask"},
		{`expect -c 'spawn $prog'`, "ask"},
		{`screen -dmS dev npm run dev`, "allow"},
		{`screen -r dev`, "allow"},
		{`screen -ls`, "allow"},
		{`man -P cat ls`, "allow"},
		{`man ls`, "allow"},
		{`expect -c 'spawn ssh h; expect "$ " { send "ls\r" }; interact'`, "allow"},

		// make: VAR=VALUE, --eval, SHELL and .SHELLFLAGS.
		{`make SHELL='mkfs.ext4 /dev/sda1'`, "deny"},
		{`make .SHELLFLAGS='-c "mkfs.ext4 /dev/sda1" x'`, "deny"},
		{`make 'X!=mkfs.ext4 /dev/sda1'`, "deny"},
		{`make 'X:=$(shell mkfs.ext4 /dev/sda1)'`, "deny"},
		{`make 'X=${shell mkfs.ext4 /dev/sda1}'`, "deny"},
		{`make 'X:=$(eval Y:=$$(shell mkfs.ext4 /dev/sda1))'`, "deny"},
		{`make --eval='all2:; mkfs.ext4 /dev/sda1'`, "deny"},
		{`make -E 'X:=$(shell mkfs.ext4 /dev/sda1)'`, "deny"},
		{`make 'X:=$(shell $(Y))'`, "ask"},
		{`make SHELL=/bin/bash test`, "allow"},
		{`make CC=clang CFLAGS='-O2 -g' all`, "allow"},
		{`make 'VERSION=$(git describe)'`, "allow"},
		{`make -C build install`, "allow"},
		{`make -j4 test`, "allow"},

		// fzf.
		{`fzf --preview 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`fzf --bind 'x:execute(mkfs.ext4 /dev/sda1)'`, "deny"},
		{`fzf --bind 'enter:become:mkfs.ext4 /dev/sda1'`, "deny"},
		{`fzf --bind=ctrl-a:execute-silent[mkfs.ext4 /dev/sda1]`, "deny"},
		{`fzf --with-shell 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`fzf --bind 'x:transform:echo hi'`, "ask"},
		{`fzf --preview 'bat --color=always {}'`, "allow"},
		{`fzf --bind 'ctrl-r:reload(ls)'`, "allow"},
		{`fzf --bind 'ctrl-y:execute-silent(echo {} | wl-copy)+abort'`, "allow"},
		{`fzf --height 40% --preview-window right:60%`, "allow"},

		// Watchers: nodemon, cargo watch, entr, watchexec.
		{`nodemon --exec 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`nodemon -x sh -- -c 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`nodemon app.js '$(mkfs.ext4 /dev/sda1)'`, "deny"},
		{`cargo watch -s 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`cargo watch -x 'run; mkfs.ext4 /dev/sda1'`, "deny"},
		{`cargo watch -- mkfs.ext4 /dev/sda1`, "deny"},
		{`cargo +nightly watch -s 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`entr mkfs.ext4 /dev/sda1`, "deny"},
		{`entr -s 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`entr -rs 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`watchexec mkfs.ext4 /dev/sda1`, "deny"},
		{`watchexec -- 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`nodemon --exec 'go run .'`, "allow"},
		{`nodemon -w src -e ts --exec 'ts-node src/index.ts'`, "allow"},
		{`nodemon app.js`, "allow"},
		{`cargo watch -x test`, "allow"},
		{`cargo watch -x check -x test`, "allow"},
		{`cargo watch -c -w src -x run`, "allow"},
		{`cargo build --release`, "allow"},
		{`entr -r make test`, "allow"},
		{`entr -c go test ./...`, "allow"},
		{`watchexec -e go -- go test ./...`, "allow"},
		{`watchexec -w src -e rs cargo test`, "allow"},

		// Package runners.
		{`npx mkfs.ext4 /dev/sda1`, "deny"},
		{`npm exec -- mkfs.ext4 /dev/sda1`, "deny"},
		{`npm x mkfs.ext4 /dev/sda1`, "deny"},
		{`npm exec -c 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`pnpm exec mkfs.ext4 /dev/sda1`, "deny"},
		{`pnpm -C web exec mkfs.ext4 /dev/sda1`, "deny"},
		{`pnpm exec -c 'mkfs.ext4 /dev/sda1'`, "deny"},
		{`pnpm dlx mkfs.ext4 /dev/sda1`, "deny"},
		{`yarn exec mkfs.ext4 /dev/sda1`, "deny"},
		{`yarn dlx mkfs.ext4 /dev/sda1`, "deny"},
		{`bunx mkfs.ext4 /dev/sda1`, "deny"},
		{`bun x mkfs.ext4 /dev/sda1`, "deny"},
		{`npx prettier --check .`, "allow"},
		{`npm exec -- eslint .`, "allow"},
		{`pnpm exec vitest`, "allow"},
		{`pnpm exec tsc --noEmit`, "allow"},
		{`pnpm dlx create-vite app`, "allow"},
		{`pnpm install`, "allow"},
		{`yarn exec jest`, "allow"},
		{`bunx tsc`, "allow"},

		// go -exec, -toolexec, -vettool; gdb -ex.
		{`go test -exec 'mkfs.ext4 /dev/sda1' ./...`, "deny"},
		{`go run -exec 'mkfs.ext4 /dev/sda1' .`, "deny"},
		{`go build -toolexec 'mkfs.ext4 /dev/sda1' .`, "deny"},
		{`go test ./... -exec mkfs.ext4`, "deny"},
		{`go vet -vettool=mkfs.ext4 ./...`, "deny"},
		{`gdb -ex 'shell mkfs.ext4 /dev/sda1'`, "deny"},
		{`gdb -batch -ex '!mkfs.ext4 /dev/sda1'`, "deny"},
		{`gdb -ex 'pipe info | mkfs.ext4 /dev/sda1'`, "deny"},
		{`gdb -ex 'make; mkfs.ext4 /dev/sda1'`, "deny"},
		{`gdb -eval-command='shell mkfs.ext4 /dev/sda1'`, "deny"},
		{`gdb --eval='shell mkfs.ext4 /dev/sda1'`, "deny"},
		{`gdb -ex 'python import os'`, "ask"},
		{`go test -exec 'sudo -n' ./...`, "allow"},
		{`go test ./...`, "allow"},
		{`go test -run TestX -count=1 ./pkg/...`, "allow"},
		{`go build -o bin/app ./cmd/app`, "allow"},
		{`go vet ./...`, "allow"},
		{`gdb -batch -ex run -ex bt ./a.out`, "allow"},
		{`gdb -q -ex 'break main' -ex run --args ./a.out x`, "allow"},
		{`gdb -p 1234 -batch -ex bt`, "allow"},

		// A GNU long option abbreviated to a unique prefix.
		{`su --comm 'mkfs.ext4 /dev/sda1'`, "deny"},
	})
}
