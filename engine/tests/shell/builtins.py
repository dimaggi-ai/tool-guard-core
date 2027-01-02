"""builtins.py: is every command of the installed bash and zsh judged?

A command of the shell can change a variable whose name stands nowhere in the text: read $'\\x50'. The reader has a list
of the commands that can do this (agents/shell.json). The others are in HARMLESS: they change no variable, or they only
give it a number. A command that is in neither list is an error: a new version of a shell may have brought it.
A shell that is not installed is skipped."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

LISTS=json.loads((Path(__file__).parents[3]/'crates/tg-policy/agents/shell.json').read_text())['shell']
HARMLESS=set('''! ( (( - . : [ [[ ]] { } bg break builtin bye caller case command continue dirs disown do done echo echotc echoti elif else end esac exec exit
false fg fi for function hash help if in kill let limit log logout nocorrect noglob pwd rehash return select shift suspend test then time times true ttyctl
type ulimit umask unalias unfunction unhash unlimit until whence where which while'''.split())
ASK={'bash':['--norc','--noprofile','-c','compgen -b; compgen -k'],'zsh':['-fc','zmodload zsh/parameter; print -rl -- ${(ko)builtins} ${(o)reswords}']}

def main():
    known=HARMLESS|{word.split(':')[0] for line in LISTS for word in line.split()}
    wrong=0
    for shell,question in ASK.items():
        program=shutil.which(shell)
        if not program: print(f'{shell}: not installed'); continue
        names=set(subprocess.run([program,*question],stdout=subprocess.PIPE,text=True,check=True,timeout=20).stdout.split())
        missing=sorted(names-known)
        wrong+=len(missing)
        print(f'{shell}: {len(names)} commands and key words, {len(missing)} not judged',*missing)
    return wrong>0

if __name__=='__main__': sys.exit(main())
