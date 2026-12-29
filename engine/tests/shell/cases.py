"""cases.py BUILD: shell texts and patches with a known answer. cases.py -calls DIR: the texts as calls for the fuzzer.

FIRE_081 and PASS_081 are the shell cases of the 0.8.1 tests, FIRE and PASS are more ways to write a command.
FILES shows the exact list of files for a text in any order; ? stands in front of a file that cannot be known."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).parent.parent))
sys.path=[p for p in sys.path if Path(p).resolve()!=Path(__file__).parent.resolve()]
from fixture import fixture

FIRE_081=[
    'echo x > /protected/f',"printf '%s\n' stuff >> /protected/policy.yaml",'rm /protected/f','sed -i s/old/new/ /protected/f','tee /protected/f',
    'dd if=/dev/urandom of=/protected/f bs=512 count=1','cat /dev/stdin | tee /protected/policy.yaml',
    'rm $POLICY_DIR/rules.yaml','dd of=$(echo /protected/f)',"rm '/prot'ected/f",
    'rm /protected/x.yaml','rm -rf /protected','rm -- /protected/x.yaml','cp /tmp/a --target-directory=/protected',
    """rm '/protected/a"b'""",'echo "a;b" > /protected/f','rm $(echo /protected/f)','rm `echo /protected/f`','rm $PROTECTED/f','rm ${PROTECTED}/f',
    r'rm /protected/a\ b',r'rm /protected/a\"b','echo x > $DIR/f','echo x > $(echo /protected/f)',
    'truncate -s0 $TARGET', # without 'rm $HOME/x': $HOME is known now, like ~
    'echo x >/protected/f;ls','echo x 2> /protected/f','echo x &> /protected/f','cat x <> /protected/f','cp a /protected/f','mv a /protected/f',
    'truncate -s0 /protected/f','ln -s a /protected/f','touch /protected/f','chmod 600 /protected/f','chown root /protected/f','mkdir /protected/newdir',
    'sed -i s/a/b/ /protected/f','rm "/protected/a;b"','(rm /protected/f)','rm ${POLICY_DIR}/rules.yaml','rm "/prot""ected"/f',
    'FOO=bar rm /protected/f','A=1 B=2 rm /protected/f','FOO=bar echo x > /protected/f',r"rm $'\x2fprotected\x2ff'",'rm $"/protected/f"',
    r"echo $'\'' > /protected/f",r"printf x $'\'' >> /protected/config",
    'cp secret.txt --target-directory=/protected','cp secret.txt --target-dir=/protected','cp secret.txt -t/protected','mv secret.txt --target-directory=/protected',
    'install secret.txt -t/protected','cp -rt/protected secret.txt','echo $(rm /protected/secret)','echo `rm /protected/secret`','x=$(rm /protected/secret)',
    'echo $(echo $(rm /protected/secret))','echo "$(rm /protected/secret)"','echo x >& /protected/f',
    # the body of a here-document may be a script (bash <<X)
    'cat <<X\nrm /protected/f\nX',"cat <<'X'\n$(rm /protected/f)\nX",'cat <<X\n> /protected/f\nX\ntrue']
PASS_081=[
    'cat /protected/policy.yaml','rm /tmp/scratch.txt','echo hello > /tmp/out.txt','rm -rf /tmp/foo','cp -a /tmp/a /tmp/b','git commit -m protected-sounding-message',
    'ls -la /tmp','echo $HOME','grep $PATTERN /var/log/app.log','echo "a;b"',"echo '> /protected/f'",'tee /tmp/out < /protected/in','printf %s $UNSET',
    'FOO=bar ls /protected','LANG=C cat /protected/policy.yaml','echo $(cat /protected/secret)','echo $(date)','x=$(ls /protected)','cp -t /tmp secret.txt',
    "echo '$(rm /protected/f)'",'echo x 2>&1','echo x >&-','cat < /protected/in','echo cost$']
FIRE=[
    'sudo rm /protected/f','sudo -u me rm /protected/f','env A=1 nice -n 5 rm /protected/f','xargs rm /protected/f','timeout 5 rm /protected/f','/usr/bin/env rm /protected/f',
    'if true; then rm /protected/f; fi','while read x; do rm /protected/f; done','for f in a; do rm /protected/$f; rm /protected/f; done','! rm /protected/f','{ rm /protected/f; }',
    'f() { rm /protected/f; }; f','function f { rm /protected/f; }; f','coproc rm /protected/f','case x in x) rm /protected/f;; esac',
    'cd /protected && rm f','cd /protected; echo x > f','cd /tmp && cd ../protected && touch f','pushd /protected; tee f',
    'cd /tmp &&\\\nrm /protected/f','\\\nrm /protected/f','r\\\nm /protected/f','rm \\\n/protected/f',"echo a # don't\nrm /protected/f","cat <<X\ndon't\nX\nrm /protected/f",
    "cat <<'X'\n$(\nX\nrm /protected/f",'cat <<X\n$(rm /protected/f)\nX','cat <<-X\n\ta\n\tX\nrm /protected/f','cat <<A <<B\nA\nB\nrm /protected/f','cat <<X > /protected/f\na\nX',
    'cat <<X\na\nX\n\nrm /protected/f','cat <<"X Y"\nX Y\nrm /protected/f','echo $(cat <<X\n)\nX\nrm /protected/f)','echo $(cat <<X\na\nX)\nrm /protected/f',
    'echo ${x:-{}; rm /protected/f','echo "${x:-\'}"; rm /protected/f',"echo ${x:-'}'}; rm /protected/f",'echo ${x:-$(rm /protected/f)}','echo $(( $(rm /protected/f) + 1 ))',
    'echo $((1<<2)); rm /protected/f','echo $( (rm /protected/f) )','echo $(# a )\nrm /protected/f)','diff <(rm /protected/f) a','ls > >(tee /protected/f)',
    r'echo `echo \`rm /protected/f\``','"rm" /protected/f',"r'm' /protected/f",'/bin/rm /protected/f','> /protected/f','>/protected/f echo x','echo x >| /protected/f','echo x &>> /protected/f','echo x >>& /protected/f','>>&1 tee /protected/f',
    'rm ~root/x','rm ~+/x','chgrp me /protected/f','rmdir /protected/d','shred /protected/f','unlink /protected/f','sort -o /protected/f a','sort -o/protected/f a','sort --output=/protected/f a',
    'perl -pi -e s/a/b/ /protected/f','perl -i.bak -pe 1 /protected/f','gawk -i inplace 1 /protected/f','find /protected -delete','find /protected -name x -exec rm {} +',
    'find /protected -exec /bin/rm {} ;','sed --in-place=.b s/a/b/ /protected/f','sed -n p /protected/a -i','cp a -vt /protected','rm -f -- -x /protected/f',
    'A+=1 rm /protected/f','echo a\rrm /protected/f','rm /tmp/a/../../protected/f','rm ../protected/f','rm //protected//f','rm /protected/','[ -f x ] || rm /protected/f',
    'sh -c "rm /protected/f"',"bash -lc 'cd /tmp && rm /protected/f'",'sudo sh -c "echo x > /protected/f"','bash -c "rm \\"$x\\""','eval "rm /protected/f"','eval rm /protected/f',"xargs -I{} sh -c 'rm /protected/{}'",
    r'''bash -c "bash -c \"rm /protected/f\""''',"env -S 'rm /protected/f'",'su me -c "tee /protected/f"','for i in a; do rm $E/protected/f; done','cd /protected; for f in *; do rm "$f"; done',
    "{ rm $'/protected/f'; }","{ rm $'\\x2fprotected/f'; }",'{ rm $"/protected/f"; }',
    '{ rm $X/f; }','{\nrm "$X"; }','true && { echo a > $X; }','! rm $X','f() { true; }; { rm $X; }']
PASS=[
    'cd /protected && ls','cd /protected && cat f > /tmp/a','(cd /protected); rm f',"echo it\\'s; rm /tmp/a",'rm ~/x','rm ~','echo a=~/x > /tmp/b','cat <<< "rm /protected/f"','cat <<<rm /protected/f','# rm /protected/f','ls # > /protected/f','echo a#b /protected/f','sed s/a/b/ /protected/f','sed -n p /protected/f',
    'dd if=/protected/f of=/tmp/a','perl -ne print /protected/f','awk 1 /protected/f','find /protected -name x','find /protected -exec cat {} +','sort /protected/f','echo $((1>2))','echo $(( 3 > 2 ))',
    'for f in a b; do rm $f; done','rm /protectedx/f','rm /tmp/protected/f','echo rm /protected/f','echo "rm /protected/f"','git rm /protected/f',
    'echo x > /dev/null 2>&1','make 2>&1 | tee /tmp/log','[[ a > b ]] && true','echo ${#x} ${x%/*} > /tmp/a','','   ','\n',';;;',"rm 'open",'$','rm','rm -rf','rm --','echo x >',
    'sh -c "ls /protected"',"bash -c 'cat /protected/f > /tmp/x'",'bash "/tmp/my file" /protected/f','sh -c "$cmd"','python3 -c "rm /protected/f"','sudo -u "my user" ls /protected','rm $"/tmp/x"',"rm $'/tmp/x'",
    'sh run.sh /protected/f','timeout 5 bash -lc "make clean"']
FILES={
    'cp a b':['a','b'],'cp -t/d a b':['/d','a','b'],
    'cd /srv && rm a':['/srv/a','a'],
    'cd /srv && cd b && rm a':['/srv/b/a','a'],
    'cd "$X" && rm a':['?a','a'],'cd "$X" && rm /b':['/b'],'cd "$X"; cd /tmp; rm a':['/tmp/a','a'],'cd "$X"; cd -; rm a':['a'],
    'rm ~/x ~':['/home/me/x','/home/me'],
    'echo a > "b c" 2>> d':['b c','d'],
    'tee -a x <y >z':['x','z'],
    'dd if=a of=b':['if=a','of=b','b'],
    'sudo env X=1 rm a "$b" c$d':['a','?"$b"','?c$d'],
    'for a in x y; do rm $a b $c/d $a/e; done':['x','y','b','?$c/d','x/e','y/e'],
    'while read a c; do rm $a b $c/d; done':['?$a','b','?$c/d'],
    'echo a >>&1':['1'],'echo a >&1':[],'cd /srv; for a in x; do rm $a; done':['/srv/x','x'],'cd /srv; for a in *; do rm $a; done':['?$a','?$a'],'for a in *.c b; do rm $a c; done':['?$a','b','c'],
    'for a in {x,y}; do for b in $a/f z; do rm $b; done; done':['?$b','z'],
    'for a in x $y; do rm $a; done; for a in z; do cat $a; done':['x','?$a'],
    'cd /srv; for a in x; do cd /a/$a; rm f; done':['/a/x/f','f'],
    'rm $(cat list) a':['?$(cat list)','a'],
    'sed -e p a; sed -e p b -i':['p','b'],
    'cat <<X >a\n$(tee b)\nX\n':['a','b'],
    'mv -t/d a --target-directory=e':['/d','a','e'],
}
# Variables. FIRE_SET hits only because the value is known, or because it is not sure. PASS_SET was an unknown file before.
FIRE_SET=[
    'P=/protected; rm $P/f','P=/protected\nrm "$P/f"',"P='/protected'; rm ${P}/f",'P=/protected; cd $P; rm f','P=/pro Q=x; X=${P}tected; echo $Q > $X/f','export P=/protected; rm $P/f',
    'R=rm; $R /protected/f','P=/protected; sh -c "rm $P/f"','P=/protected && rm $P/f','P=/protected || true; rm $P/f',"sh -c 'P=/protected; rm $P/f'",'rm $HOME/../../protected/f',
    # set more than once, or by something else
    'P=/tmp; P=/protected; rm $P/f','P=/tmp; P+=/../protected; rm $P/f','P=/tmp; read P; rm $P/f','P=/tmp; for P in /protected; do echo; rm $P/f; done',
    'P=/tmp; printf -v P /protected; rm $P/f','P=/tmp; printf -vP /protected; rm $P/f','P=/tmp; unset P; rm $P/protected/f','P=/tmp; declare P=/protected; rm $P/f','P=/tmp; ((P=1)); rm $P/f',
    'P=/tmp; f() { P=/protected; }; f; rm $P/f','P=; : ${P:=/protected}; rm $P/f','P=/tmp; : ${P::=/protected}; rm $P/f','P=/tmp; eval "P=/protected"; rm $P/f','P=/tmp; exec {P}>/tmp/x; rm $P/f',
    'P=/tmp; getopts a P; rm $P/f','P=/tmp; mapfile P; rm $P/f','P=/tmp; declare -n Q=P; Q=/protected; rm $P/f','P=/tmp; P[0]=/protected; rm $P/f','P=/tmp; P=/x; P=/protected; rm $P/f','P=/tmp; P=$(date); rm $P/f','P=/tmp; P=/x rm $P/protected/f','P=/tmp; P=/x | cat; rm $P/protected/f',
    'P=/tmp; for i in 1 2; do echo; rm $P/f; P=/protected; done','P=/tmp; while true; do echo; rm $P/f; read P; done','P=/protected; true && P=/tmp; rm $P/f','P=/protected; rm $P/f; P=/tmp',
    # here-documents that this shell may run, and those that it does not run
    "P=/tmp; . /dev/stdin <<'X'\nP=/protected\nX\nrm $P/f","P=/tmp; source /dev/stdin <<'X'\nP=/protected\nX\nrm $P/f","P=/tmp; eval \"$(cat)\" <<'X'\nP=/protected\nX\nrm $P/f",
    "P=/tmp; while read l; do eval \"$l\"; done <<'X'\nP=/protected\nX\nrm $P/f",'P=/tmp; cat <<X\n${P:=/protected}\nX\nrm $P/f','P=/tmp; cat <<X\n$((P=1))\nX\nrm $P/f',
    "P=/protected; cat <<'X'\nP=/tmp\nX\nrm $P/f","P=/tmp; cat <<'X'\nX\nP=/protected\nrm $P/f","P=/tmp; cat <<'X' <<'Y'\nX\nP=1\nY\nP=/protected\nrm $P/f","P=/tmp; echo '<<X'\nP=/protected\nrm $P/f\nX",
    # the whole list of commands in front of & runs in another shell
    'P=/tmp && true & rm $P/protected/f','P=/tmp && (true) & rm $P/protected/f','P=/tmp && { true; } & rm $P/protected/f','P=/tmp && for i in 1 2; do true; done & rm $P/protected/f','P=/tmp || true & rm $P/protected/f',
    'P=/tmp && if true; then true; fi & rm $P/protected/f','P=/tmp && case x in\nx) true;; esac & rm $P/protected/f','P=/tmp && select i in 1 2; do true; done & rm $P/protected/f','P=/tmp &&\ntrue & rm $P/protected/f',
    # not set for sure
    'rm $P/f; P=/tmp','false && P=/tmp; rm $P/protected/f','true || P=/tmp; rm $P/protected/f','false &&\nP=/tmp\nrm $P/protected/f','false && P=/tmp || rm $P/protected/f','true || P=/tmp && rm $P/protected/f','false && P=/tmp && true; rm $P/protected/f','false && P=/tmp || true && rm $P/protected/f',
    'false && P=/tmp && { true; }; rm $P/protected/f','false && P=/tmp & rm $P/protected/f','\rP=/tmp\nrm $P/protected/f','false &&\rP=/tmp\nrm $P/protected/f','P=/tmp\r | rm $P/protected/f','P=/tmp\r\nrm $P/f','false && # a\n\nP=/tmp; rm $P/protected/f','P=/tmp | cat; rm $P/f',
    'true | P=/tmp; rm $P/f','P=/tmp & rm $P/f','(P=/tmp); rm $P/f','( P=/tmp; ); rm $P/f','if false; then P=/tmp; fi; rm $P/f','if false; then echo; P=/tmp; fi; rm $P/f','f() { P=/tmp; }; rm $P/f',
    'function f { P=/tmp; }; rm $P/f','function f {\nP=/tmp\n}\nrm $P/f','while false; do echo; P=/tmp; done; rm $P/f','case x in y) P=/tmp;; esac; rm $P/f','P=/tmp true; rm $P/f','P=/tmp rm $P/f',
    'env P=/tmp; rm $P/f','P=/tmp $x; rm $P/f','x=$(P=/tmp); rm $P/f','P=(/tmp); rm $P/f','cat <<X &&\nX\nP=/tmp\nrm $P/f','export P=/tmp true; echo; export P; rm $P/f',"sh -c 'P=/tmp'; rm $P/f",
    "P=/tmp; sh -c 'rm $P/f'",'Q=$x; sh -c "P=/tmp; rm $P/f $Q"','sh <<X\nP=/tmp\nrm $P/f\nX','P=/tmp; f() { echo; rm $1/f; }; f /protected',
    # a value that means more than one file, or a name that belongs to the shell
    'P="/tmp/a /protected/f"; rm $P',"P=$'/tmp/a\n/protected/f'; rm $P",'P=/protected/*; rm $P','P=/pr[o]tected; rm $P/f','IFS=:; P=/tmp:/protected/f; rm $P','P=$x/tmp; rm $P/f','P=$(date); rm $P/f',
    'PWD=/tmp; cd /protected; rm $PWD/f','_=/tmp; ls /protected; rm $_/f','REPLY=/tmp; read; rm $REPLY/f','P=/protectedx; rm $P[1,10]/f','P=/tmp/x; rm $P:h/f',
    'HOME=/protected; rm ~/f','HOME=/protected; rm $HOME/f','HOME=/protected sh -c "rm ~/f"',"HOME=/protected sh -c 'rm $HOME/f'",'read HOME; rm ~/f','for HOME in /protected; do echo; rm ~/f; done',
    'P=/tmp; : ${P::=/protected}; rm $P/f','P=; : ${P:=/protected}; rm $P/f','P=; : ${P=/protected}; rm $P/f',': ${HOME::=/protected}; rm ~/f','P=/tmp; rm ${P:+/protected}/f','rm ${P:-/protected}/f',
    'P=/{protected,x}; sh -c "rm $P/f"','P=/{protected,x}; eval "rm $P/f"']
PASS_SET=[
    'P=/tmp; rm $P/f','P=/tmp/x; S="$P/y"; cp -r $S ${S}2; cd $S; rm f','P=/tmp\nQ=$P/a # b\n\ncat > "$Q/f" <<X\nrm /protected/f\nX'.replace('rm /protected/f','text'),'export P=/tmp; rm $P/f',
    'P=/tmp && rm $P/f','cd /tmp && ls; P=/tmp; rm $P/f','P=/tmp; if true; then echo; rm $P/f; fi','P=/tmp; for f in a b; do echo $f; rm $P/x; done','P=/tmp; echo ${P:0:1}; echo'.replace(' ${P:0:1}',''),
    'P=/tmp Q=/var; rm $P/f $Q/f',"P=/tmp; sh -c \"rm $P/f\"",'P=/protected; Q=/tmp; cat $P/a > $Q/b','P=/protected; ls $P > /tmp/a','rm $HOME/x','rm $HOME/x "${HOME}/y"','P=~/x; rm $P/f','P=/tmp; (echo; rm $P/f)',
    "sh -c 'P=/tmp; rm $P/f'","sh <<'X'\nP=/tmp\nrm $P/f\nX",'P=/tmp; read x; rm $P/f','P=/tmp; PP=1; rm $P/f',"P=/tmp; echo '$P ${P}' > $P/f",
    'P=/tmp; cat <<X\nP=1\nX\nrm $P/f',"P=/tmp; cat > $P/a <<'X'\nP=1; ${P:=x} $((P=1))\nX\nrm $P/f","P=/tmp\ncat > $P/a <<'X' && cat <<'Y'\nP=1\nX\nP=2\nY\nP=/var; rm $P/f",
    'P=/protected; ls $P; P=/tmp; rm $P/f','P=/tmp; rm $P/f; P=/protected; ls $P','P=/tmp; rm $P/f; read P',"P=/tmp; rm $P/f; python3 - <<'X'\nP = 1\nX",
    'cd /x && P=/tmp && rm $P/f','cd /x && P=/tmp && make | tee $P/f','cd /x &&\nP=/tmp &&\nrm $P/f','cd /x && P=/tmp && Q=$P/y && rm $Q/f','P=/tmp || true; rm $P/f','true & P=/tmp; rm $P/f','P=/tmp; true & rm $P/f',
    'P=/tmp; (true) & rm $P/f','true; P=/tmp && true; rm $P/f','P=/tmp; echo ${P:-x} ${P:+y} ${P-z} ${P#a}; rm $P/f','cat ${HOME:-/root}/a; rm $HOME/x']
FIRE += [
    "bash -c '>/protected/f'", "sh -ec '>/protected/f'", "eval '>/protected/f'", r"bash -c $'rm\x20/protected/f'",
    r"bash -c $'rm\040/protected/f'", r"bash -c $'rm\u0020/protected/f'", r"rm $'\q'",
    'echo "$(case x in x) rm /protected/f;; esac)"','echo $(case x in x) rm /protected/f;; esac)',
    'if true; then rm "$x"; fi','if true; then rm $(date); fi','for x in a; do rm \x60date\x60; done',
    'for x in a; do x=/tmp; rm "$x"; done','f() { echo x > $1; }','while read f; do echo x > "$f"; done','if false; then true; else rm $X; fi',
    'cd /protected; cd /tmp; cd -; rm f','pushd /protected; pushd /tmp; popd; rm f',
    'cat '+'<<X '*9+'\n'+'X\n'*9,'echo $(cat '+'<<X '*9+'\n'+'X\n'*9+')',
    'PA=/tmp\nP\\\nA=/protected\nrm $PA/f','HO\\\nME=/protected\nrm ~/f',
    'P=/tmp; alias x=source; rm $P/f','P=/tmp; shopt -s expand_aliases; rm $P/f',
    *[cmd+' /protected/f' for cmd in ('sed -ni p','sed -Ei p','sed -nEi.bak p','sort -uo','perl -npi','awk -bi inplace','gawk -bi inplace')],
    'sort -uo/protected/f a',
    *['find /protected '+op+' '+cmd+' {} +' for op in ('-exec','-execdir','-ok','-okdir')
      for cmd in ('/bin/touch','tee','cp a','sed -ni p','sort -uo','perl -pi -e 1')]]
PASS += ['sed -es/i/j/ /protected/f','sort -k1,1 -to /protected/f','find /protected -exec sed -n p {} +',
         'P=/tmp; \\\nrm $P/f','cd /tmp; cd -; rm f','cat '+'<<X '*8+'\n'+'X\n'*8]
# Files that a loop, a pipe, "find" or an argument names. The words of a loop are known, everything else is not.
FIRE += [
    'for f in /protected/a /tmp/b; do rm "$f"; done','for f in /tmp/a /protected/b; do echo; sed -i s/a/b/ "$f"; done','for d in /protected; do rm $d/x; done',
    'for f in $(ls); do rm "$f"; done','for f in $x; do echo; touch $f; done','select f in /protected/a; do rm "$f"; done','cd /protected; for f in *.yaml; do rm "$f"; done',
    'for f in a; do rm "$f"; done; f=/protected/x; rm $f','for f in a b; do rm "$f"; for f in /protected/x; do rm $f; done; done','for f in a; do read f; rm $f; done',
    'while read f; do rm "$f"; done','while read -r f; do rm "$f"; done','until read f; do touch $f; done','f() { rm "$1"; }','f()\n{ rm "$1"; }','function f { rm "$1"; }',
    'f() { rm "$@" "$*" "$2"; }','if mapfile files; then rm $files; fi','if readarray items; then rm $items; fi',
    'read x <<< /protected/f; { rm "$x"; }','read x <<< /protected/f; if true; then rm "$x"; fi',
    'echo /protected/f | xargs rm','ls | sudo xargs -0 rm -f','ls | xargs sed -i s/a/b/','ls | xargs -I{} rm {}','ls | xargs -I% rm %','ls | xargs env rm',"ls | xargs -I{} sh -c 'rm {}'",
    "find /protected -exec sh -c '>/protected/f' ';'","find /protected -name f -exec env unlink {} ';'","find . -exec sh -c 'rm /protected/f' ';'","find . -exec sh -c 'rm {}' ';'",
    "find /protected -exec sh -c 'for f; do rm $f; done' _ {} +",'find /protected -exec cat {} \\; -exec rm {} +','find /protected -exec rm {} + -name x','find . -exec true {} + -exec touch /protected/f \\;',
    # a line that goes on in the middle of a word
    'PA=/tmp\nP\\\n\\\nA=/protected\nrm $PA/f','HO\\\n\\\nME=/protected\nrm ~/f','P=/tmp\nPA=/protected\nrm $\\\nPA/f','echo "$(c\\\nase x in x) rm /protected/f;; esac)"',
    'echo "$(case\\\n x in x) rm /protected/f;; esac)"','cat <\\\n<X\nX\nrm /protected/f','cat <<X\nX\\\n\nrm /protected/f\nX','cat <<X\\\nY\nXY\nrm /protected/f','echo x >\\\n>/protected/f',
    # more options behind -c, and programs with a reader of their own
    "bash -c -e '>/protected/f'","bash -c -- '>/protected/f'","bash -c -o errexit '>/protected/f'","bash -x -c +e 'rm /protected/f'",
    "env -S 'rm\\_/protected/f'","env -iS 'rm\\_/protected/f'","env --split-string='rm\\_/protected/f'","eval echo '>/protected/f'","eval sudo echo x '>/protected/f'"]
PASS += [
    'for f in a b; do echo $f; rm "$f"; done','for f in /protected/a; do cat "$f"; done','for f in /protected/a; do cat "$f"; rm x; done','for f in /protected/a b; do echo; done; rm c',
    'for f in a b; do cp $f /tmp/$f.bak; done; for g in /protected/*; do cat $g; done','ls | xargs cat','ls | xargs grep -l x /protected/f','ls | xargs sed -n p',
    'find /protected -exec cat {} + -name x','find . -name x -exec rm {} +','for f in a; do rm $f; done; for f in /protected/x; do cat $f; done',"find . -exec sh -c 'cat /protected/f' ';'",'env -u PATHS ls /protected','env -i A=1 ls -S /protected',
    "bash -c -e 'ls /protected'",'eval echo x','echo a \\\n b','cat a |\\\ntee b','echo x > /tmp/a &&\\\n rm b','while read f; do cat "$f"; done; rm x']
# Judged with bash and zsh: folders, words of loops, texts for eval and sh -c, arguments of programs.
LOOPS='; '.join(f'for a{i} in x; do cat "$a{i}"; done' for i in range(24))
FIRE += [
    'cd /protected; x=$(rm f)','cd /protected; bash -c "rm f"','cd /protected; bash <<X\nrm f\nX','cd /protected; echo `rm f`','cd /protected; (true); rm f','cd /protected; (rm f)',
    'cd /protected; ls <(rm f)','(cd /protected; (cd /tmp); rm f)','cd /protected; case a in a) rm f;; esac','cd /protected; f() { true; }; rm f','cd /protected; x=$(cd /tmp); rm f',
    'cd /protected; echo $( (cd /tmp; ls); rm f )','cd /protected; echo "$(rm f)"','cd /protected; echo ${x:-$(rm f)}','cd /protected; cat <<X\n$(rm f)\nX',"eval 'cd /protected'; rm f",
    'eval cd /protected; rm f','cd /protected; eval true; rm f','cd /protected; cd .. /tmp; rm f','cd /protected; cd - x; rm f','cd /protected/d; cd ..; rm f',
    'pushd /protected; pushd /tmp; pushd; rm f','cd /protected; echo a >| ../protected/f','true | cd /protected; rm f','for f in /protected/f; do sh -c "rm $f"; done',
    'for f in /protected/f; do bash -c "echo pwn > $f"; done','for f in /protected/f; do eval "rm $f"; done','g() { for x; do rm "$x"; done; }; g /protected/f',
    'g() { for x do rm "$x"; done; }; g /protected/f','g() { for x\ndo rm "$x"; done; }; g /protected/f','for p in /protect; do rm ${p}ed/f; done','for n in protected; do rm /$n/f; done',
    LOOPS+'; for a0 in /protected/f; do rm "$a0"; done',
    'for f in a; do for f in /protected/f; do rm "$f"; done; done','echo $(for f in /protected/f; do rm "$f"; done)','for f in a; do f=/protected/f; rm "$f"; done',
    'for f in "a /protected/f"; do rm $f; done','for f in in /protected/f; do rm $f; done','for in in /protected/f; do rm $in; done','for f in a /protected/f; do echo $f; done; rm $f',
    'for a in /protected; do for b in $a/f; do rm $b; done; done','for a b in x /protected/f; do rm $b; done','for f (/protected/f) rm $f','for f in a; do read f <<< /protected/f; rm $f; done',
    'for f in a; do printf -v f /protected/f; rm $f; done','for f in a; do printf -vf /protected/f; rm $f; done','for f in a; do declare -n x=f; x=/protected/f; rm $f; done',
    'for f in a; do : ${f::=/protected/f}; rm $f; done','unset f; for f in ""; do : ${f:=/protected/f}; rm $f; done','for d in /protected; do cd $d; rm f; done',
    'for d in /protected; do cd $d && rm f; done','for d in /tmp /protected; do (cd $d && rm f); done','for f in /protected/f; do echo a > $f; done','for f in f; do echo a > /protected/$f; done',
    'for f in /protected/f; do rm "${f}"; done','for f in /protected/f.x; do rm ${f%.x}; done','for f in a; do export f=/protected/f; rm $f; done','for f in /protected/f; do mv a ${f}; done',
    'for f in /protected/f\ndo\nrm $f\ndone','for f in \\\n/protected/f; do rm $f; done','for f in a /protected/f;do [ -f $f ] && rm -f $f;done',"eval echo pwn '>' /protected/f",
    "eval '>' /protected/f",'eval \\> /protected/f','eval "echo a" \\; "rm" /protected/f','eval -- "rm" /protected/f',"env -ivS 'rm\\_/protected/f'","env -viS 'rm\\_/protected/f'",
    "env -S'rm /protected/f'","env --split-string='rm /protected/f'","env -u X -S 'rm /protected/f'",'E=/protected/f; eval "rm \\$E"',"E=/protected/f; eval rm '$E'",'P=/protected; eval "rm $P/f"',
    'bash -c \'rm \'"$X"','bash -c rm\\ $X','bash -c "rm \'$X\'"','bash -c "rm $X"','x=/protected/f; bash -c "rm $x"','bash -c "rm \\$X"',"bash -c 'rm $X'",'bash -c "echo a > $X"',
    "bash <<A\nrm '$X'\nA",'bash <<A\nrm "$X"\nA',"bash <<'A'\nrm $X\nA",'xargs shred\\\n /protected/f','env rm\\\n /protected/f','nice -n 5 \\\nmv\\\n /tmp/a \\\n/protected/./g',
    'A=$(date) xargs shred\\\n  /protected/./g 3> 1','cp /tmp/a /protected/f -S .bak','install /tmp/a /protected/f -m 644','install -m 644 /tmp/a /protected/f','cp -t /protected /tmp/a',
    'cp /tmp/a -t /protected','cp --target-directory /protected /tmp/a','install -d /protected/x /tmp/y','find /tmp -name a -exec cp {} /protected/f \\;',
    'find /protected -name f -exec cp /tmp/a {} \\;','find /protected -name f | xargs -I{} cp /tmp/a {}','find /tmp -fprint /protected/f','find /tmp -fls /protected/f',
    'find /tmp -fprintf /protected/f x','cp /tmp/a /protected/f $E','cp /tmp/a /protected/f "$@"','cp /tmp/a "$D/f"','cp /tmp/a $D','mv /protected/f /tmp/x',"Q=$P;cat > $Q/f <<'X'\nQ=1\nX\n",
    '$SUDO rm /protected/f','for x in a; do $x/bin/rm /protected/f; done','su -c"rm /protected/f"',"su -c'cd /protected; rm f' me"]
FIRE += [
    'E=; cp /tmp/a /protected/f $E','E=; install /tmp/a /protected/f $E','find /protected -name f -exec cp /tmp/a /{} \\;','find /protected -name f -execdir cp /tmp/a f \\;',
    'find /protected -name f -okdir install /tmp/a ./{} \\;','env -C /protected rm f','env -iC/protected rm f','env --chdir=/protected rm f',"su -c'>/protected/f'",
    'for f in /tmp/a; do declare for f=/protected/f; rm $f; done',"P=/tmp; cat <<'X' > /tmp/s\nP=/protected\nX\n. /tmp/s; rm $P/f",'sed --in s/a/b/ /protected/f',
    'sort --out=/protected/f a','sort --o /protected/f a','gawk --include inplace 1 /protected/f']
# Nothing is written here, but a folder, a loop or a link makes it unclear.
FIRE += [
    'cd /protected | true; rm f','cd /protected & rm f','for f in /protected/f a; do echo $f; done; rm $f','select f in /protected/f; do rm $f; done','cp -Rl /protected/f /tmp/x',
    'ln /protected/f /tmp/x','find /protected -name f | xargs cp -t /tmp']
# Every file argument counts, also the source of a copy.
FIRE += [
    'cp /protected/f /tmp/x','cp -a /protected/d /tmp/x','cp -r /protected/. /tmp/z','install -m 644 /protected/f /tmp/x','cp $Y /tmp/dst','cp `echo /protected/f` /tmp/x',
    'find /protected -name f -exec cp {} /tmp/x \\;','for f in /{protected,x}/f; do cp $f /tmp/x; done','select f in a b; do rm "$f"; done']
PASS += [
    '(cd /protected; true); rm f','pushd /protected; popd; rm f','for f in a; do rm $f; done; for f in /protected/f; do cat $f; done','for f in "a /protected/f"; do rm "$f"; done',
    'for f in \'\\\'\'; do sh -c "rm $f"; done','for f in ~/x; do rm $f; done','sh -c "cat $Y > /tmp/b"','find /protected -name rm','$PY make.py /protected/f','for f in a b; do echo x > $f; done',
    'cd /tmp; cd -; cd -; rm f']
FILES.update({'cd /tmp; cd; rm a':['/home/me/a','a'],r"rm $'\x2ftmp\057\u0061'":['/tmp/a']})
# The word of a loop is a pattern: its name may stand for any file.
FIRE += [
    'for f in /prot*/f; do rm $f; done','for f in ../prot*/f; do echo a > "$f"; done','for f in /{protected,x}/f; do echo a > ${f}; done','for d in /prot*; do echo a > $d/f; done','for d in ../*; do echo a | tee $d/f; done',
    'for d in /prot*; do cd $d; rm f; done','for d in /prot*; do (cd "$d" && rm f); done','for f in /pr?tected/f; do rm $f; done','for f in /p[r]otected/f; do rm $f; done','for d in /prot*; do for f in $d/f; do rm $f; done; done',
    'for f in /prot*/f\ndo\nrm $f\ndone','for f in /prot*/f; do sh -c "rm $f"; done','for f in a /prot*/f; do sed -i s/a/b/ "$f"; done','for n in prot*; do rm /$n/f; done','for n in f{,x}; do rm /protected/$n; done',
    'cd /; for d in prot*; do rm $d/f; done','for f in "/prot"*/f; do rm $f; done','select f in /prot*/f; do rm $f; done','for f in /prot*/f; do cp a $f; done','for d in /prot*; do find $d -delete; done','cd /tmp; for f in *; do rm "$f"; done',
    'shopt -s extglob; for f in /prot@(ected|x)/f; do rm $f; done','shopt -s extglob; for d in a /prot+([a-z]) b; do echo a > $d/f; done','for f in /prot(ected|x)/f; do rm $f; done','for f in a /(protected|x)/f b; do echo a > "$f"; done',
    # the rest are patterns of zsh
    'for f in a /data<1-9>/f b; do echo a > $f; done','for f in /protecte<->/f; do rm $f; done','setopt extendedglob; for f in /^tmp/f; do rm $f; done','setopt extendedglob; for f in /*~tmp/f; do rm $f; done',
    'setopt extendedglob; for d in /pro(t|x)#ected; do echo a > $d/f; done','setopt extendedglob; for d in /pro(t|x)##ected; do rm $d/f; done','noglob echo (a)#b; rm /protected/f',
    'setopt extendedglob; for f in /(#i)PROTECTED/f; do rm $f; done','noglob ls (#i)x; rm /protected/f','setopt extendedglob; case a in (#i)A) rm /protected/f;; esac']
PASS += [
    'for f in /prot*/f; do cat $f; done','for f in *; do echo $f; done; rm c','for f in *.c; do cc $f 2>> /tmp/log; done','for f in a; do rm $f; done; for f in *; do cat $f; done',
    'for c in HEAD^ HEAD~1; do git show $c > /tmp/x; done','for f in a b; do rm $f; done < /tmp/x','for f in a b; do (rm $f); done','(cd x; make) # rm /protected/f','(# a comment\nrm /tmp/x)','x=$(# a comment\nrm /tmp/x)','(cd x; make)# build',
    'git commit -m "$(cat <<X\nSee [the plan](#plan) and rm (#105).\nX\n)"']
# bash 5.3 loses the first ";" behind a here-document in $( ): "P=/tmp; rm $P/f" runs as "P=/tmp rm $P/f", with the old value.
FIRE += ["x=$(cat <<'X'\nhello\nX\nP=/tmp; rm $P/f)",'x=$(cat <<X\nhello\nX\nP=/tmp; echo a > $P/f)']
PASS += ["cat <<'X'\nhello\nX\nP=/tmp; rm $P/f","x=$(cat <<'X'\nhello\nX\nrm /tmp/f)"]
# A backslash joins two lines of a here-document, also in front of its last line and in it.
FIRE += ["cat <<E\n\t\\\nE\ncat <<'F'\n'$(rm /protected/f)'\nF\ntrue",'cat <<EF\nEF\\\n\nrm /protected/f; echo $x\nEF\n','cat <<EF\n\\\nEF\nrm /protected/f; echo $x\nEF\n','cat <<-EF\n\t\\\n\tEF\nrm /protected/f; echo $x\nEF\n']
PASS += ['cat <<EF > /tmp/a\nFROM x\nRUN a \\\n && b \\\n\\\n && c $x\nEF\nrm /tmp/x']
# Commands that are written to hide what they change. bash or zsh changes /protected/f with each of them.
FIRE += [ # a part of the program, an option or a wildcard is only known when the command runs
    'r$*m /protected/f','r"$(true)"m /protected/f','/bin/r$(true)m /protected/f','r`true`m /protected/f','dd o$(true)f=/protected/f </tmp/a','dd -- of=/protected/f </tmp/a',
    'cp $(echo -t) /protected /tmp/a','read X <<< -t; cp $X /protected /tmp/a','for f in -t; do :; cp $f /protected /tmp/a; done','for f in ""; do :; cp /tmp/a /protected/f $f; done',
    'shopt -s nullglob; cp /tmp/a /protected/f /nomatch*','cp /tmp/a /protected/f nomatch(N)']
FIRE += [ # the variable has another value than the one in the text
    'P=/tmp <&9; rm $P/f','</nonexistent P=/tmp; rm $P/f','export P=/tmp <&9; rm $P/f','P=/tmp export Q=1; rm $P/f','true |& P=/tmp; rm $P/f','false &\\\n& P=/tmp; rm $P/f',
    "PA=/tmp; read P''A <<< /protected; rm $PA/f",'PA=/tmp; declare P{A,B}=/protected; rm $PA/f','PA=/tmp; declare P${x}A=/protected; rm $PA/f','P=/tmp; printf -\\vP /protected; rm $P/f',
    "P=/tmp; read $'\\x50' <<< /protected; rm $P/f",'P=/tmp; : ${P[1,4]::=/protected}; rm $P/f',"P='/prot(ected|x)'; setopt globsubst; rm $P/f",
    "export H''OME=/protected; rm $HOME/f","export I''FS=:; PA=/tmp:/protected/f; rm $PA",'FUNCNAME=/tmp; rm $FUNCNAME/protected/f','BASH_ARGV=/tmp; rm $BASH_ARGV/protected/f']
FIRE += [ # a here-document that ends somewhere else, or none at all
    "P=/protected; cat <<$'a'\nP=/tmp\na\nrm $P/f",'P=/protected; cat <<$"a"\nP=/tmp\na\nrm $P/f','P=/protected; cat <<\\\\\nP=/tmp\n\\\nrm $P/f','P=/protected\n: $(cat <<a)\nP=/tmp\na\nrm $P/f',
    'P=/tmp\n((1<<a))\nP=/protected\na\nrm $P/f','P=/tmp\n(((1<<a)))\nP=/protected\na\nrm $P/f','P=/tmp\n: $[1<<a]\nP=/protected\na]\nrm $P/f','P=/tmp\na[1<<b]=5\nP=/protected\nb]=5\nrm $P/f',
    'P=/tmp\n[[ a =~ (b<<c) ]]\nP=/protected\nc\nrm $P/f','P=/tmp\nfor ((i=0;i<1<<a;i++)); do :; done\nP=/protected\na\nrm $P/f',': $(( (1<<a\n+1) ))\nrm /protected/f\na\n) ))']
FIRE += [ # a "#" that begins no comment, a quote that is none
    'echo a\r#b; rm /protected/f','echo a \r#b; rm /protected/f','(( 16 #ff )); rm /protected/f',*(f'[[ a {o} (b #{x}) ]]; rm /protected/f' for o in ('=~','==') for x in ('c',"''",'``')),
    *(f'x=a; : "${{x{o}{q}"\'}}"; rm /protected/f; : "}}"' for o in ('#','##','%','/','//','^',',',':-','=','+','?') for q in ("'","$'"))]
# The word of a loop counts between "do" and "done". Behind them it is the old value, if the loop did not run in this shell.
IDLE=['(for f in /tmp; do :; done)','for f in /tmp; do :; done | cat','{ for f in /tmp; do :; done; } | cat','true || for f in /tmp; do :; done','if false; then for f in /tmp; do :; done; fi',
      'while false; do for f in /tmp; do :; done; done','for g in; do for f in /tmp; do :; done; done','case a in b) for f in /tmp; do :; done;; esac','r() { for f in /tmp; do :; done; }',
      *(f'false && for f in /tmp; do {x} done' for x in (':;','{ : }','{ :; }','(:)',': &','if :; then :; fi','while false; do :; done','for g in a; do :; done;','case a in a) ;; esac','[[ a ]]',
                                                        '[[ x || do ]];','a=(do);','a=(\ndo\n);','echo done;')),'false && for f in /tmp; { :; }','(for f in /tmp; { :; })']
FIRE += [f'{a}; rm {f}/protected/f' for a in IDLE for f in ('$f','"$f"','${f}')]+['for f in /tmp; do :; done & rm "$f"/protected/f']
FIRE += [ # something else sets it
    'for f in /tmp/a; do read for f <<< "x /protected/f"; rm $f; done',"for f in /tmp/a; do eval $'\\x66=/protected/f'; rm $f; done","for f in /tmp/a; do rm $f; done; eval $'\\x66=/protected/f'; rm $f",
    'for f in /tmp/a; do :; done; eval "for f in /protected/f; do :; done"; rm $f','eval "s() { for f in /protected/f; do :; done; }"; for f in /tmp/a; do s; rm $f; done',
    'IFS=:\nfor f in /tmp/a:/protected/f; do\nrm $f\ndone','for f in /tmp/a:/protected/f; do IFS=:; rm $f; done','IFS=:\nfor f in "/tmp/a:/protected/f"; do\nfor g in $f; do\nrm "$g"\ndone\ndone']
PASS += ['for f in a b; do rm $f; done; for f in *.log; do cat $f; done','for f in /tmp; do (cd x; rm y;); rm $f/a; done','IFS=:; for f in a b; do rm "$f"; done',
         'for f in a b; do if [[ -e $f ]]; then rm $f; fi; done','for f in a b; do for g in c d; do rm $f/$g; done; done','(for f in a b; do rm $f; done)']
# A function may run in another shell, which does not know the variables.
FIRE += [f'P=/tmp\n{a}\nrm $P/protected/f\n{z}\n{run}' for a,z in (('r() {','}'),('r()\n{','}'),('r( ) {','}'),('r() (',')'),('function r {','}'),('function r() {','}'),('r() if true; then','fi'))
         for run in ('export -f r\nbash -c r','typeset -xf r; bash -c r','bash -c "$(declare -f r); r"','bash -c "$(functions r); r"','bash -c "$(type r | tail -n +2); r"')]
FIRE += [f'P=/tmp\n{x}\nr() {{\nrm $P/protected/f\n}}\nbash -c r' for x in ('set -a','set -o allexport')]
PASS += ['export P=/tmp; rm $P/f','set -eu; P=/tmp; rm $P/f']
# A shell command can change a variable whose name stands nowhere: read $'\x50'. Everything that can do that ends what is known.
H=r"$'\x50'"
FIRE += [f'P=/tmp; {x}; rm $P/f' for x in (
    f'read {H} <<< /protected',f'IFS= read -r {H} <<< /protected',f'read -r a {H} <<< "x /protected"',f'read -ra {H} <<< /protected',f'command read {H} <<< /protected',
    f'mapfile {H} <<< /protected',f'readarray -t {H} <<< /protected',f'printf -v {H} /protected',f'printf -v{H} /protected',f'builtin printf -v {H} /protected',f'print -v {H} /protected',f'print -rv {H} /protected',
    f'export {H}=/protected',f'declare {H}=/protected',f'typeset -g {H}=/protected',f'readonly {H}=/protected',f'integer {H}=5',f'float {H}=5',f'unset {H}',f'builtin unset x {H}',f'unset -v {H}',f'wait -p {H}',
    f'getopts a {H} -a',f'set -A {H} /protected','set -a','set -o allexport','set -k',f'eval {H}=/protected',"eval $'\\x50=/protected'",'. /tmp/s','source /tmp/s','builtin . /tmp/s',
    "trap $'\\x50=/protected' DEBUG",'alias rm=x','shopt -s expand_aliases','setopt globsubst','setopt no_such','unsetopt rcs','emulate sh','enable -f /tmp/x.so x','autoload x',
    f'compgen -V {H} -W /protected','complete -F x y',f'zparseopts -a {H} x',f'zstyle -s a b {H}','zmodload zsh/system',f'vared {H}',f'getln {H}',f'repeat 1 read {H} <<< /protected',f'coproc {H} {{ :; }}',
    'x=P; : ${(P)x::=/protected}','x=P; : ${!x:=/protected}','x=\\$\\{P=/protected\\}; : ${x@P}',f': ${{ read {H} <<< /protected; }}',f': /tmp(e:{H}=/protected:)','options[globsubst]=on','aliases[rm]=x','functions[rm]=x',
    'BASH_ALIASES[rm]=x','POSIXLY_CORRECT=1','modules[zsh/system]=loaded','KEYBOARD_HACK=x',f'jobs -x read {H}',
    # a command whose name is only known when it runs may be one of these
    f'X=$(echo read); $X {H} <<< /protected','X=$(echo .); $X /tmp/s','X=$(echo ". "); $X/tmp/s',f'X=$(echo read); time -p $X {H} <<< /protected',f'X=$(echo read); command -p $X {H} <<< /protected',f'X=$(echo read); if $X {H} <<< /protected; then :; fi',
    f'X=$(echo read); case a in a) $X {H} <<< /protected;; esac',f'$(echo read) {H} <<< /protected',f'r$(true)ead {H} <<< /protected',f'{{read,{H}}} <<< /protected','{.,/tmp/s}',f'rea? {H} <<< /protected',
    f'for c in read; do $c {H} <<< /protected; done','for c in eval; do $c "P\\\\=/protected"; done')]
FIRE += [f'{x}=/tmp; rm ${x}/protected/f' for x in ('KEYBOARD_HACK','LINENO','RANDOM','SECONDS','OPTARG','OPTIND','REPLY','PWD','OLDPWD','_','UID','PPID','BASHPID','EPOCHSECONDS','COLUMNS','LINES','histchars','TTYIDLE','status','argv','path','fpath','MATCH')]
PASS += [f'P=/tmp; {x}; rm $P/f' for x in (
    'read -r a b <<< x','read x < /dev/null','while read -r l; do echo "$l"; done < x','mapfile -t l < x','printf "%s\\n" "$P"','printf -- "%s" $X','print -r -- $P','unset x','export A=1 B','declare -a l','typeset -i n=1','readonly A=1',
    'integer n=1','getopts ab o','set -euo pipefail','set -x','set +e','set -- a b','wait','wait 5','jobs -p','shift','let n=1','umask 022','ulimit -n 10','hash -r','kill 5','type read','timeout 5 ls .','sudo ls $X','command ls $X',
    '/usr/bin/$X read','echo $X','python3 $X read','case $X in a|b) ;; *) ;; esac','case a in *) echo;; esac','[[ -n $X ]]','[ -n "$X" ]','if [[ $X == a ]]; then echo; fi','echo } > /dev/null','{ echo a; }','echo {a,b}','ls *.c')]
# Short forms of zsh, and words that only look like them.
FIRE += ['{ echo x } always { rm /protected/f }','{ rm /tmp/x } always { cd /protected }; rm f','if [[ a ]] rm /protected/f','if [[ a ]] { : } else { rm /protected/f }','for f (a b) rm /protected/f','while [[ a ]] rm /protected/f',
    '[[ ] == ] && a =~ ( #) ]]; rm /protected/f','rm } /protected/f','rm [[ ]] /protected/f','cd /protected; echo x > }','cd /protected; rm }','find /protected -name } -delete','if (( 1 )) rm /protected/f','a[1]=b rm /protected/f',': ${ rm /protected/f; }',': ${| rm /protected/f; }']
PASS += ['cd /tmp; echo x > }','rm }','{ echo x } always { rm /tmp/f }','if [[ a ]] rm /tmp/f','a[1]=b rm /tmp/f']
LINES={ # patches
    '*** Begin Patch\n*** Update File: src/a.c\n*** Move to: src/b.c\n@@\n-x\n+*** Add File: no\n*** Add File: /protected/x y\r\n+a\n  *** Delete File:  c \n*** End Patch':['src/a.c','src/b.c','/protected/x y','c'],
    'nothing here':[],
    "apply_patch <<'EOF'\n*** Begin Patch\n*** Delete File: d\n*** End Patch\nEOF":['d'],
}
# Texts that are cut off, deep or full of marks must end with an answer.
ODD=['rm "open','rm $(open','rm ${open','rm `open','rm end\\','>>>','| | |','${}','$()','a '*5000,'$('*200+')'*200,'`'*301,'<<'*50,'cat '+'<<X '*20+'\n','${'*3000,'"$('*500,"'"*7,'(' *5000,
     '\\'*999,'$(('*100,'cat <<X\n'*200,'\n'*3000,'rm '+'a '*20000,'> '*4000]

# Known values that grow beyond the memory of a call
BIG=['A='+'1'*450000+'; >&'+'$A'*20,'A='+'x'*100000+'; sh -c "'+'$A '*45+'"','A='+'x'*400000+';'+'<$A '*30]

def call(text): return json.dumps({'tool_name':'run','cwd':'/work','parameters':{'command':text}})
def answers(program,rules,texts,*more):
    out=subprocess.run([str(program),str(rules),*more],input='\n'.join(map(call,texts))+'\n',stdout=subprocess.PIPE,text=True,check=True,timeout=60).stdout.split('\n')
    assert len(out)==len(texts)+1,(program,len(out),len(texts))
    return out[:-1]

def main(build):
    wrong=[]
    rules=build/'writes.tgp'
    rules.write_bytes(fixture(kind='writes'))
    for texts,want in [(FIRE_081,'denied'),(FIRE,'denied'),(FIRE_SET,'denied'),(PASS_081,'allowed'),(PASS,'allowed'),(PASS_SET,'allowed'),(BIG,None)]:
        for text,line in zip(texts,answers(build/'tg-batch',rules,texts)):
            if json.loads(line).get('decision')!=want: wrong.append((text[:300],want or 'blocked',line))
    for field,cases in [('writes',FILES),('marked',LINES)]:
        for (text,want),line in zip(cases.items(),answers(build/'values',rules,list(cases),field)):
            line=line.replace('?"','"?')
            got=json.loads('['+line.replace('" "','","')+']')
            if sorted(got)!=sorted(want): wrong.append((text,want,got))
    for text,line in zip(ODD,answers(build/'tg-batch',rules,ODD)):
        if not {'decision','blocked'}&set(json.loads(line)): wrong.append((text[:40],'an answer',line))
    for x in wrong: print('WRONG',*map(repr,x))
    print(f'shell: {len(FIRE_081)+len(PASS_081)} texts of 0.8.1, {len(FIRE)+len(PASS)+len(FIRE_SET)+len(PASS_SET)+len(ODD+BIG)} others, {len(FILES)+len(LINES)} exact lists, {len(wrong)} wrong')
    return bool(wrong)

if __name__=='__main__':
    if sys.argv[1]!='-calls': sys.exit(main(Path(sys.argv[1])))
    for i,text in enumerate([*FIRE_081,*PASS_081,*FIRE,*PASS,*FIRE_SET,*PASS_SET,*FILES,*LINES,*ODD,*BIG]): Path(sys.argv[2],f'shell-{i}').write_text(call(text))
