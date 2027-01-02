import concurrent.futures
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import time
from fixture import NONE,fixture,file,sections,pack,checksum

build=Path(sys.argv[1])
batch=build/'tg-batch'
hook=build/'tg-hook'
def run(args,data=b'',code=0):
    p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    assert p.returncode==code,(args,p.returncode,p.stdout[:200],p.stderr[:400])
    return p.stdout

def interrupted(args,sig):
    with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
        if sig:
            os.write(p.stdin.fileno(),b' '*200000) # a pipe holds less, so the program is reading when this returns
            p.send_signal(sig)
        return p.wait(timeout=10),p.stdout.read()

def change(data,i,j,x):
    parts=sections(data)
    parts[i][j*4:j*4+4]=pack(x)
    return file(parts)

def bad_files(path):
    plugin=(Path(__file__).absolute(),100,256)
    neg=fixture(kind='plugin',negate=True,plugin=plugin)
    path.write_bytes(neg)
    run([batch,path],code=2)
    s=sections(neg)
    s[5]=pack(3,0,5,1,1,0,4,0) # plugin, jump over TRUE, NOT
    path.write_bytes(change(file(s),4,17,4))
    run([batch,path],code=2)
    s[5]=pack(3,0,5,2,1,0,4,0) # plugin AND (NOT TRUE)
    path.write_bytes(change(file(s),4,17,4))
    run([batch,path])
    sample=fixture()
    for i,j,x in [(2,7,2),(2,9,20001),(3,11,50),(3,16,2),(4,14,1),(4,15,0),(4,17,2),
                  (5,1,2),(6,1,15),(6,2,1),(7,4,11),(7,2,6),(7,63,11),(8,3,0),(8,4,0),(8,2,1<<14),
                  (9,4,2),(9,5,3),(10,0,15),(11,2,1),(12,1,269),(12,4,3),(13,2,2),
                  (14,3,2),(16,0,99999),(17,14,100),(17,20,8)]:
        path.write_bytes(change(sample,i,j,x))
        run([batch,path],code=2)
    # A non-ASCII range is legal. Invalid scalar bounds and truncated sets are not.
    s = sections(fixture(kind='prog'))
    s[14][:16] = pack(1, 0x10000, 0x10ffff, 1)
    path.write_bytes(file(s))
    run([batch,path])
    for args in [(1,0,0x110000,1),(6,0,0,1),(6,len(s[10])//4-1,1,1)]:
        s[14][:16] = pack(*args)
        path.write_bytes(file(s))
        run([batch,path],code=2)
    for index in [3,4,11]:
        s=sections(sample)
        s[index]*=2
        path.write_bytes(file(s))
        run([batch,path],code=2)
    for i in [0,1,56,64,112,210]:
        data=bytearray(sample)
        data[i]^=1
        path.write_bytes(data)
        run([batch,path],code=2)
    for i,x in [(0,2),(256,1),(264,3),(268,1)]:
        s=sections(sample)
        s[1][i]=x
        path.write_bytes(file(s))
        run([batch,path],code=2)
    s=sections(fixture(plugin=(batch,100,100)))
    s[15]*=8
    path.write_bytes(file(s,last=15))
    check(path,call('OK'))
    for i in range(2,18): # one record less than the file says
        path.write_bytes(file(s,last=i,extra=1))
        run([batch,path],code=2)
    s=sections(sample)
    s[5]+=pack(5,1)
    path.write_bytes(change(file(s),4,17,2))
    run([batch,path],code=2)
    s=sections(sample)
    s[0][0]=255
    path.write_bytes(file(s))
    run([batch,path],code=2)

def call(x,**extras):
    return json.dumps({'tool_name':'run','parameters':{'x':x,**extras}}).encode()
def check(path,data):
    return json.loads(run([batch,path],data))

def fast_paths(path):
    # "nother" and "native" share a filter byte. Only an exact alias may match.
    s=sections(fixture())
    def alias(name,tool):
        start=len(s[0])
        s[0]+=name+b'\0'+tool+b'\0'
        return pack(start,len(name),start+len(name)+1,len(tool))+s[16][16:24]
    s[16]=alias(b'nother',b'else')+s[16]+alias(b'native',b'else')
    s[17][136+48:136+56]=pack(0,3)
    path.write_bytes(file(s))
    for name,matched in [('Native',1),('nother',0),('nxxxxx',0)]:
        data=json.dumps({'tool_name':name,'parameters':{'x':'!'}}).encode()
        assert json.loads(run([batch,'-agent','test',path],data))['policies_matched']==matched

    # Exercise quotes, escapes, control bytes and high bytes at each position in a vector.
    path.write_bytes(fixture())
    for size in range(32):
        prefix=b'{"TOOL_NAME":"run","PARAMETERS":{"x":"'+b'a'*size
        for suffix in (b'!',b'\\"!',b'\\u0021','é!'.encode()):
            assert check(path,prefix+suffix+b'"}}')['decision']=='denied'
        assert check(path,prefix+b'\x1f!"}}')=={'error':'json'}

    # Distinct final match after four, eight and nine table lookups on one field.
    for count in (4,5,8,9):
        s=sections(fixture())
        s[1][33]=0
        s[1][ord('?')]=1
        s[1]+=b'\0'+sections(fixture())[1]
        s[12]+=pack(270,538,3,2,2,2)
        s[11]=s[11]*(count-1)+pack(8,0,1)
        s[3][-4:]=pack(count)
        s[6]=b''.join(pack(1,8,i)+s[6][12:] for i in range(count))
        s[5]=b''.join(pack(3,i) for i in range(count))
        s[4][-4:]=pack(count)
        path.write_bytes(file(s))
        assert check(path,call('!'))['decision']=='denied'
        assert check(path,call('?'))['decision']=='allowed'

def decisions(path):
    cases={'table':('!','OK'),'prog':('a!','x'),'path':('/safe/x/file','/safe.txt'),
           'cmp':('0x1p-2',1),'field':(1,2),'in':('block','x'),'type':([],{}),
           'size':('abc','ab'),'amount':(None,None),'count':(0,0),'join':(0,0)}
    for kind,(yes,no) in cases.items():
        for negate in (True,False):
            path.write_bytes(fixture(kind=kind,negate=negate))
            a=check(path,call(yes,amount=-1,other=1,items=['block'] if kind=='join' else [1,2,3]))
            b=check(path,call(no,amount=0,other=1,items=[1,2]))
            assert (a['decision']=='denied')!=negate,(kind,a)
            assert (b['decision']=='denied')==negate,(kind,b)
    path.write_bytes(fixture(kind='exists'))
    assert check(path,call(None))['decision']=='denied'
    path.write_bytes(fixture(kind='in'))
    assert check(path,call(['block']))['decision']=='denied'
    path.write_bytes(fixture(kind='table',system=1,mode=1))
    assert json.loads(run([batch,'-mode','shadow',path],call('!')))['action_taken']=='denied'
    path.write_bytes(change(fixture(),8,7+2,257))
    assert check(path,b'{"tool_name":5}')=={'error':'json'}
    assert check(path,b'{"tool_name":null}')['policies_matched']==0
    for name in (b'parameters',b'Parameters'):
        repeated=b'{"tool_name":"run","parameters":{"x":"!"},"'+name+b'":{"other":1}}'
        assert check(path,repeated)['decision']=='allowed'
        path.write_bytes(change(fixture(),8,7*3+2,1|8|(32<<8)))
        assert check(path,repeated)['decision']=='denied'
        path.write_bytes(fixture())
    s=sections(fixture()) # a repeated member of one element leaves the other elements alone
    for name,flags,child,fields in (('obj',8|33<<8,17,[]),('x',0,NONE,[8])):
        s[8]+=pack(len(s[0]),len(name),flags,child,NONE,len(s[10])//4,len(fields))
        s[0]+=name.encode()+b'\0'
        s[10]+=pack(*fields)
    s[8][28*6+12:28*6+16]=pack(16)
    path.write_bytes(file(s))
    items=b'{"tool_name":"run","parameters":{"items":[{"obj":{"x":"!"}},{"obj":{"x":"ok"},"obj":"text"}]}}'
    assert check(path,items)['decision']=='denied'
    path.write_bytes(fixture())
    assert json.loads(run([batch,'-agent','test',path],b'{"tool_name":" Native  ","parameters":{"x":"!"}}'))['decision']=='denied'

def hooks(path):
    for args in ([],['-h'],['-rules']):
        p=subprocess.run([hook,*args],capture_output=True,timeout=10)
        assert p.returncode==2 and p.stderr==b'usage: tg-hook -rules FILE -agent NAME\n' and not p.stdout
    log=path.with_suffix('.log')
    command=[hook,'-rules',path,'-agent','test']
    path.write_bytes(fixture(on_error=1))
    assert json.loads(run(command,b'bad'))['decision']=='allow'
    closed=subprocess.run(command,preexec_fn=lambda:os.close(0),capture_output=True,timeout=10)
    assert closed.returncode==2 and not closed.stdout
    path.write_bytes(fixture(log,1))
    if Path('/dev/full').exists():
        with open('/dev/full','wb') as full:
            proc=subprocess.run(command,input=call('ok'),stdout=full,timeout=10)
            assert proc.returncode==2
        assert len(log.read_text().splitlines())==1
        log.unlink()
    assert json.loads(run(command,call('!')))=={'deny':'Review this call'}
    assert json.loads(run(command,call('ok')))=={'decision':'allow'}
    assert 'deny' in json.loads(run(command,b'bad'))
    assert log.stat().st_mode&0o777==0o600
    assert len(log.read_text().splitlines())==3
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda _:run(command,call('ok')),range(16)))
    prev=''
    for line in log.read_text().splitlines():
        item=json.loads(line)
        assert item['previous_trace_hash']==prev
        prev=item['trace_hash']
    assert len(log.read_text().splitlines())==19
    prior=log.read_bytes()
    def short_log():
        resource.setrlimit(resource.RLIMIT_FSIZE,(len(prior)+40,len(prior)+40))
    for required in (0,1):
        path.write_bytes(fixture(log,required))
        short=subprocess.run(command,input=call('ok'),capture_output=True,preexec_fn=short_log,timeout=10)
        assert short.returncode==2*required and bool(short.stdout)!=bool(required) and log.read_bytes()==prior
        assert short.stderr==f'cannot write the audit log: {log}\n'.encode()
    last=prior.splitlines()[-1]
    log.write_bytes(prior[:-1]+b' '*(4*1024*1024-len(last))+b'\r\n')
    run(command,call('ok'))
    log.write_bytes(prior[:-1]+b' '*(4*1024*1024+1-len(last))+b'\n')
    run(command,call('ok'),2)
    log.write_bytes(prior)
    bad=bytearray(log.read_bytes())
    bad[bad.rindex(b'sha256:')+10]=ord('f')
    log.write_bytes(bad)
    run(command,call('ok'),2)
    assert log.read_bytes()==bad
    log.write_bytes(b'{"trace_hash":"x"')
    run(command,call('ok'),2)
    assert log.read_bytes()==b'{"trace_hash":"x"'
    path.write_bytes(fixture(timeout=40))
    process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert process.wait(timeout=10)==2 and not process.stdout.read()
    process.stdin.close()
    run(command,b' '*1048577,2)
    assert not run(command[:-1]+['silent'],call('!'),2)
    run(command[:-1]+['unknown'],b'',2)
    path.write_bytes(fixture(timeout=20000))
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
        assert interrupted(command,sig)[0]==2
    cmd=command[:-1]+['antigravity']
    assert json.loads(run(cmd,call('ok')))['decision']=='deny'
    for sig in (None,signal.SIGABRT,signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
        ag=sections(fixture(timeout=20000 if sig else 50))
        ag[17][136:144]=pack(len(ag[0]),11)
        ag[0]+=b'antigravity\0'
        path.write_bytes(file(ag))
        code,out=interrupted(cmd,sig)
        assert code==0 and json.loads(out)['decision']=='deny'
    assert json.loads(run(cmd,b'x'*1048577))['decision']=='deny'
    path.write_bytes(b'x')
    assert json.loads(run(cmd))['decision']=='deny'
    run(command,code=2)

def broken_log(path):
    log=path.parent/'broken.log'
    command=[hook,'-rules',path,'-agent','test']
    path.write_bytes(fixture(log,1))
    for _ in range(2):
        run(command,call('ok'))
    first,second=log.read_bytes().splitlines(True)
    def after(data,records):
        log.write_bytes(data)
        run(command,call('ok'))
        rows=[json.loads(line) for line in log.read_bytes().splitlines()]
        assert [r.get('previous_trace_hash','') for r in rows]==['']+[r['trace_hash'] for r in rows[:-1]]
        assert len(rows)==records,(len(rows),data[-40:])
    # A full 0.8.1 record omits empty fields that still contribute to its hash.
    row=json.loads(first)
    row.update(engine_version='0.8.1',session_id='',amount=0,evaluation_duration_ms=0)
    def compact(r):
        return json.dumps(r,separators=(',',':')).encode()
    legacy={k:v for k,v in row.items() if k not in (
        'agent_version','turn_number','applied_rule_results','primary_citation','applied_primary_citation',
        'suggested_response','escalated_to','previous_trace_hash','signed_by','deep_eval')}
    row['session_id']=legacy['session_id']='s'*(4*1024*1024-len(compact(legacy)))
    row['trace_hash']=''
    canonical=compact(row).replace(b'"amount":0,',b'"amount_bits":0,').replace(
        b'"evaluation_duration_ms":0,',b'"evaluation_duration_micros":0,')
    assert len(canonical)>4*1024*1024
    legacy['trace_hash']='sha256:'+hashlib.sha256(canonical).hexdigest()
    full=compact(legacy)
    assert len(full)==4*1024*1024
    after(full+b'\r\n',2)
    after(full+b'\n'+second[:200],2)
    after(first+full[:len(full)-1],2)
    after(full+b'\n'+full[:len(full)-1],2)
    after(full+b'\n'+full[:-1]+b' \r\r\r',2)
    for invalid in (full+b' ',full.replace(b'sssss',b'sssst',1)):
        log.write_bytes(invalid+b'\n')
        run(command,call('ok'),2)
        assert log.read_bytes()==invalid+b'\n'
    # A crash can stop a record at any byte.
    for k in [*range(1,64),*range(64,len(second)-1,37),len(second)-2]:
        after(first+second[:k],2)
    for k in (1,17,18,900): # the proxy begins with another member
        after(first+second.replace(b'"_canonical_v":"v2",',b'')[:k],2)
    after(second[:200],1)
    after(first+second[:200]+bytes(300),2)
    after(first+bytes(300),2)
    after(first+second[:-1],3)
    # Version 0.7 hashed other fields. The hook looks only at the form of its records.
    old=(Path(__file__).parents[2]/'api/fixtures/v070-hook.jsonl').read_bytes()
    last=old.splitlines(True)[-1]
    for data in (old,old[:-1],old+first[:200],old+last[:300],old[:-len(last)]+b'{"_canonical_v":"v1",'+last[1:]):
        after(data,4)
    # Nothing else may be cut off.
    changed=second[:-1].replace(b'"decision":"allowed"',b'"decision":"denied"')
    assert changed!=second[:-1]
    for data in (first+changed,first+second+b'{"other":1',first+b'{"trace_id":"hook',first.replace(b'allowed',b'denied')+second[:200],b'text',
                 *(old[:-len(last)]+last.replace(a,b) for a,b in ((b'{',b'{"_canonical_v":"v3",'),(b'{',b'{"engine_version":"",'),(b'sha256:3b',b'sha256:3B'),(b'sha256:3b',b'sha256:3g'),(b'"trace_hash"',b'"hash"'),(b'"decision"',b'"answer"')))):
        log.write_bytes(data)
        done=subprocess.run(command,input=call('ok'),capture_output=True,timeout=10)
        assert done.returncode==2 and done.stderr.decode()==f'the last record of the audit log is damaged: {log}\n',done
        assert log.read_bytes()==data
    # A full disk stops this call but not the later ones.
    log.write_bytes(first)
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE,(len(first)+100,)*2)
    done=subprocess.run(command,input=call('ok'),capture_output=True,timeout=10,preexec_fn=limit)
    assert done.returncode==2 and done.stderr.decode()==f'cannot write the audit log: {log}\n',done
    assert log.read_bytes()==first
    after(first,2)
    # Many hooks can stand in line for the log.
    with open(f'{log}.lock') as lock:
        for ms,code in ((0,0),(300,2)):
            path.write_bytes(fixture(log,1,timeout=ms))
            fcntl.flock(lock,fcntl.LOCK_EX)
            process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            process.stdin.write(call('ok'))
            process.stdin.close()
            time.sleep(.6)
            fcntl.flock(lock,fcntl.LOCK_UN)
            assert process.wait(timeout=5)==code

def watch(path):
    log=path.parent/'watch.log'
    command=[hook,'-rules',path,'-agent','test']
    path.write_bytes(fixture(log,flags=1|4))
    deep=b'{"tool_name":"run","parameters":{"x":'+b'['*600+b']'*600+b'}}'
    for data in (call('!'),b'bad',b' '*1048577,deep):
        out=run(command,data)
        assert json.loads(out)=={'decision':'allow'} if len(data)<99 else not out,data[:40]
        item=json.loads(log.read_text().splitlines()[-1])
        assert (item['decision'],item['action_taken'],item['mode'])==('denied','allowed_shadow','shadow' if data==call('!') else ''),item
    path.write_bytes(fixture(path.parent/'absent'/'x.log',flags=1|4))
    assert not run(command,call('!'))
    for sig in (None,signal.SIGABRT,signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
        path.write_bytes(fixture(flags=4,timeout=20000 if sig else 40))
        assert interrupted(command,sig)==(0,b'')

def paths(path):
    def prepare(prefix,flags,windows=False,part=None,fold=False):
        s=sections(fixture(flags=2*windows|8*fold,kind='path'))
        names=[part,prefix] if part else [prefix]
        for i,name in enumerate(names,1):
            s[9][24*i:24*i+8]=pack(len(s[0]),len(name.encode()))
            s[0]+=name.encode()+b'\0'
        s[6][12:20]=pack(len(names),flags|(len(names)-1)<<8)
        path.write_bytes(file(s))
    def hit(v):
        return check(path,call(str(v)))['decision']=='denied'
    root=path.parent.resolve()
    folder=root/'safe'
    folder.mkdir()
    link=root/'alias'
    link.symlink_to(folder)
    prepare(str(folder),2|4|32)
    gone=root/'gone'
    gone.mkdir()
    data=call('relative')+b'\n'+call(str(folder))+b'\n'
    result=subprocess.run([batch.absolute(),path.absolute()],input=data,cwd=gone,preexec_fn=gone.rmdir,
                          capture_output=True,check=True,timeout=10)
    relative,absolute=map(json.loads,result.stdout.splitlines())
    assert relative.get('blocked') and absolute['decision']=='denied'
    assert hit(link/'missing'/'file')
    dangling=root/'pending'
    dangling.symlink_to('safe/new')
    assert hit(dangling) and hit(dangling/'child')
    dangling.write_text('created')
    assert (folder/'new').read_text()=='created'
    closed,plain=root/'closed',root/'plain'
    closed.mkdir()
    closed.chmod(0)
    plain.write_text('')
    for name in (closed/'x',plain/'x',root/('n'*300)):
        assert check(path,call(str(name)))['decision']=='allowed',name
    closed.chmod(0o700)
    loop=root/'loop'
    loop.symlink_to(loop)
    assert check(path,call(str(loop))).get('blocked')
    prior=folder/'future'
    for i in range(41):
        step=root/f'link{i}'
        step.symlink_to(prior)
        prior=step
    assert hit(root/'link39')
    assert check(path,call(str(prior))).get('blocked')
    assert hit(folder/'sub'/'..'/'file')
    assert not hit(root/'safe-other')
    prepare(str(folder),2|4|8|32) # a path that does not exist fits too
    assert hit(root/'safe-other') and hit(folder) and not hit(root)
    prepare(str(folder),4|8|32)
    assert hit(f'{plain}/') and not hit(plain) and not hit(f'{root}/') # a file with a slash behind it cannot be opened
    prepare(str(folder),2|4|64)
    assert not hit(folder/'child') and hit(link/'x') and hit(root/'out')
    prepare(str(link),2|4|64) # a link in the place of an allowed folder opens nothing
    assert hit(link/'x') and hit(folder/'child')
    prepare(str(root),2|4|64)
    external=folder/'outside'
    external.symlink_to(root.parent)
    assert hit(external/'missing')
    prepare(str(folder),2|4,part=f'{folder}/*/notes') # a part of a protected folder stays open
    for name in ('a/notes/x','a/notes','b/notes/../notes/x'):
        assert not hit(folder/name),name
    (folder/'a/notes').mkdir(parents=True)
    (folder/'a/notes/up').symlink_to(folder)
    (folder/'c').mkdir()
    (folder/'c/notes').symlink_to(folder) # a link in its place opens nothing
    for name in ('x','a/x','a/notes/../x','a/b/notes/x','a/notes/up/x','c/notes/x'):
        assert hit(folder/name),name
    prepare(str(folder),2|4,part=f'{folder}/*/notes',fold=True) # macOS: any letter case is stopped, only the exact name is open
    for name in ('SAFE/x','Safe/a/notes/x','safe/a/NOTES/x'):
        assert hit(root/name),name
    assert not hit(folder/'a/notes/x') and not hit(root/'SAFE2/x')
    prepare(str(folder),2|4|64,fold=True)
    assert hit(root/'SAFE/x') and not hit(folder/'x')
    prepare(str(link),2|4|64,fold=True)
    assert hit(link/'x') and hit(folder/'child')
    if sys.platform=='darwin': # macOS finds a file by other names too
        real=Path(os.path.realpath(root))/'Stra\u00dfe caf\u00e9'
        real.mkdir()
        (real/'file').write_text('')
        info=real.stat()
        other=root/'data'
        other.symlink_to(f'//System/./Volumes/Data{real}')
        accent=str(real).replace('\u00e9','e\u0301')
        names=[str(real).upper(),accent,f'/System/Volumes/Data{real}',f'/system/volumes/VM/../data{real}',
               f'/.vol/{info.st_dev}/{info.st_ino}',str(other),f'/.nofollow{real}',f'/.resolve/16{real}']
        names=[name for name in names if os.path.exists(f'{name}/file')]
        assert len(names)>=6,names
        prepare(str(real),2|4,fold=True)
        for name in names:
            assert hit(f'{name}/file') and hit(f'{name}/new'),name
        assert not hit(f'{real}2/file')
        prepare(accent,2|4|64,fold=True) # the policy and the disk may spell an allowed folder in different letters
        assert not hit(f'{accent}/x') and not hit(real/'x') and hit(f'{names[0]}/x') and hit(other/'x')
    # "**/x" is found in every folder, also behind a link.
    (root/'tree/notes').mkdir(parents=True)
    (root/'away').symlink_to('tree/notes')
    for flags in (4|32,2|4|32):
        prepare('**/notes',flags)
        assert hit(root/'away') and hit(root/'away/x') and hit('/a/notes/x') and not hit(root/'tree')
    # A call can come from a Windows computer. Such a path is also compared as Windows reads it.
    def here(name): # in a folder of this system
        return check(path,json.dumps(dict(json.loads(call(name)),cwd=str(root))).encode())['decision']=='denied'
    names=(r'C:\data\x','C:/data/x',r'c:\DATA\x',r'C:\data',r'C:\other\..\data\x',r'C:/other\..\..\data/x',r'C:\\data\.\x',r'C:/../data\x','C:\\data. \\x',
           r'C:\data::$DATA',r'\\?\C:\data\x',r'\\.\C:/data\x',r'\\localhost\C$\data\x')
    others=(r'C:\data2\x',r'D:\data\x',r'\data\x','/data/x','C:data/x','data/x','//localhost/C$/data/x',r'\\localhost\D$\data',r'\\data\x','/c/data/x',r'\\\C:\data\x',r'\\.\C:data')
    for flags in (2,4,2|4,2|4|32,2|32):
        for data in ('C:/data',r'c:\Data',r'C:\work\..\data',r'\\?\C:\data'):
            prepare(data,flags,part=r'\\\srv') # Windows does not accept the first name: the others still count
            s=sections(path.read_bytes())
            s[6][16:20]=pack(flags)
            path.write_bytes(file(s))
            for name in names:
                assert hit(name) and here(name),(flags,data,name)
            for name in others:
                assert not hit(name) and not here(name),(flags,data,name)
        prepare(r'\\srv\share',flags)
        for name in (r'\\srv\share\x',r'\\SRV\Share',r'\\srv\share\a\..\x',r'\\?\UNC\srv\share\x'):
            assert here(name),name
        for name in (r'\\srv\other\x',r'\\srv',r'C:\srv\share\x','/srv/share/x'):
            assert not here(name),name
        for server in (r'\\srv','\\\\srv\\',r'\\?\UNC\srv',r'\\srv\*'): # the whole server
            prepare(server,flags)
            for name in (r'\\srv\share\x',r'\\SRV\c$\x',r'\\srv\share\a\..\x',r'\\?\UNC\Srv\c$',r'\\.\UNC\srv\share'):
                assert here(name),(flags,server,name)
            for name in (r'\\srv2\share\x',r'\\localhost\c$\srv',r'C:\srv\x','/srv/share/x'):
                assert not here(name),(flags,server,name)
            assert here(r'\\SRV') and here(r'\\?\UNC\srv') or server[-1]=='*'
    prepare('C:/data',2) # as version 0.8.1 compared it
    assert hit(r'C:\data\..\x') and hit(r'./C:\data\x') and not hit(r'./C:\data2\x')
    prepare('/',2)
    assert hit('./\\\\') and hit(r'C:/../\\x') and not hit(r'./\x') and not hit('x')
    for flags in (2|64,4|64,2|4|64,2|4|32|64,2|32|64):
        prepare('C:/work',flags)
        for name in (r'C:\work\x','C:/work',r'c:\WORK\a\..\x',r'C:\data\..\work\x',r'\\?\C:\work\x'):
            assert not hit(name) and not here(name),(flags,name)
        for name in (r'C:\work\..\data\x','C:/work/..\\data\\x',r'C:\work2\x',r'D:\work\x',r'\\srv\work\x',r'\\localhost\C$\work\x',r'\\\C:\work',r'\\?\pipe\x','/work/x','work/x'):
            assert hit(name) and here(name),(flags,name)
        prepare(r'\\srv\share',flags)
        assert not here(r'\\srv\share\..\x') and here(r'\\srv\other') and here(r'\\srv') and here('/srv/share/x')
        prepare(r'\\srv',flags)
        assert not here(r'\\srv\share\x') and not here(r'\\SRV\c$\x') and here(r'\\srv') and here(r'\\srv2\share\x') and here(r'\srv\x')
        prepare('/',flags) # not a folder of a Windows computer; made absolute, the name is that of a file here
        assert not here(str(folder)) and here(r'\\srv\share\x')==(not flags&32)
    prepare(str(root),2|32|64) # a word with such signs can also be the name of a file here
    assert not here('s:/a:/b:') and not here(r'C:\x')
    (root/r'C:\work\link').symlink_to(folder)
    prepare('C:/work',2|4|32|64)
    assert here(r'C:\work\link') and not here(r'C:\work\new')
    prepare('C:/work',2|4|8|64) # what cannot be found counts as outside
    assert here(r'C:\work\x')
    prepare('C:/work',2|4|8|16|64) # also where only an absolute path counts
    assert here(r'C:\work\x')
    prepare('C:/work',2|16|64)
    assert not here(r'C:\work\x') and here('work/x')
    (root/'C:/work').mkdir(parents=True) # a folder of this system with such a name, and a link that leads out of it
    (root/'C:/work/link').symlink_to(folder/'c')
    prepare('C:/work',2|4|32|64)
    assert here('C:/work/link/../x') and here('C:/work/link') and not here('C:/work/new/../x')
    for name,values in (('C:work',(r'C:\work\x','C:/work')),(r'\work',(r'\\work\x',r'C:\work\x')),('\\',(r'\\srv',r'C:\x')),
                        ('/**/work',(r'C:\a\work',r'\\srv\share\work'))): # no folder of another computer can be meant
        prepare(name,2|64)
        for value in values:
            assert hit(value) and here(value),(name,value)
    for flags in (0,2):
        prepare('*/data',flags|64) # a drive is one part of a path
        assert not hit(r'C:\data\x') and not hit(r'c:\DATA') and hit(r'C:\work\data') and hit(r'\\srv\data')
        for prefix in ('*/data','**/data','/**/data'):
            prepare(prefix,flags)
            assert hit(r'C:\data\x') and hit(r'c:\DATA') and hit(r'C:\work\data')==(prefix!='*/data'),(flags,prefix)
        prepare('**/a\\b',flags) # the text as it is counts, too
        assert hit(r'C:/x/a\b') and hit(r'./C:/x/a\b') and not hit(r'C:/x/a/c')
        prepare('C:/../data',flags)
        assert hit(r'C:\..\data\x') and hit(r'C:\data')==(flags==2) and not hit(r'C:\data2')
    s=sections(path.read_bytes())
    s[6][16:20]=pack(2|3<<8) # more parts than names
    path.write_bytes(file(s))
    run([batch,path],code=2)
    prepare('/root/*/file',2|16)
    assert hit('/root/x/file/sub') and not hit('/root/file') and not hit('root/x/file')
    prepare('C:/USER/*/File',2|16,True)
    assert hit(r'c:\user\A\..\b\file') and not hit(r'd:\user\b\file')
    prepare('//SERVER/share/**/file',2,True)
    assert hit(r'\\server\share\deep\file') and not hit(r'\\server\other\file')
    for name in (r'\\?\UNC\server\share\file',r'//server//share//file'):
        assert hit(name),name
    for name in (r'\\.\GLOBALROOT\??\C:\x',r'\\?\Volume{0}\x',r'\\.\PhysicalDrive0',r'\\.\C:',r'\\.\UNC',r'\\?\C:x','/proc/self/cwd/x','/tmp/../proc/1/root/c/x','/proc/cygdrive/x/../../self/cwd/x'):
        assert check(path,call(name)).get('blocked'),name # such a name leads to any file
    prepare(r'\\?\C:\protected.\secret ',2,True)
    for name in (r'\\?\C:\protected\secret',r'\\.\C:\protected\secret','C:/protected/secret::$DATA',
                 'C:/protected/secret.','C:/protected/secret ','/c/protected/secret','/cygdrive/c/protected/secret'):
        assert hit(name),name
    assert not hit('C:/protected/secret2')
    def relative(name):
        return check(path,json.dumps(dict(json.loads(call(name)),cwd='C:/protected')).encode())
    assert relative('c:secret')['decision']=='denied'
    assert relative('c:other')['decision']=='allowed'
    assert relative('d:other').get('blocked')
    # Git Bash keeps the drives below its own root, other programs know a root on every drive: a blocked folder counts in both.
    def result(name,cwd='C:\\work\\deep'):
        return check(path,json.dumps(dict(json.loads(call(name)),cwd=cwd)).encode())
    def inside(*args):
        return result(*args).get('decision')=='denied'
    prepare('C:/protected/secret',2|32,True)
    for name in ('/tmp/../c/protected/secret','/C/x/../protected/secret','/proc/cygdrive/c/x/../protected/secret',
                 '/cygdrive/../c/protected/secret','../../protected/secret','../../protected/secret/x','/protected/secret/x',r'\protected\secret',
                 r'\tmp\..\protected\secret','/../protected/secret',r'\??\C:\protected\secret',
                 'C:protected/secret',r'c:x\..\protected\secret\y',r'\\localhost\C$\protected\secret','//127.0.0.1/c$/x/../protected/secret',
                 '//localhost//c$/./protected/secret',r'\\.\UNC\localhost\.\c$\protected\secret'):
        assert inside(name) and inside(name,'/c/work/deep'),name
    for name in ('/c/protected/secret2','/d/protected/secret','//c/protected/secret','/c./protected/secret',
                 '/proc/cygdrive/d/protected/secret','/tmp/c/protected/secret','c/protected/secret','//localhost/d$/protected/secret',
                 '//localhost/c/protected/secret','//localhost/cc$/protected/secret',r'\c\protected\secret',r'\proc\self\cwd\x',r'\cygdrive\c\protected\secret'):
        assert result(name)['decision']=='allowed',name
    for name in ('/C/../c/protected/secret','/c/x/../../c/protected/secret','/proc/cygdrive/d/../c/protected/secret','/cygdrive/c/../../c/protected/secret',
                 '../../../c/protected/secret/x','../../../protected/secret','/a/../protected/secret','C:/../protected/secret',r'c:..\x\..\protected\secret\y',
                 '//localhost/c$/../c$/protected/secret','//server/../x','//..'):
        assert result(name)['blocked']=='path above the root of its drive or share',name
    for name in ('///c/protected/secret',r'\\/c\protected/secret',r'\//c/protected/secret',r'/\\protected\secret',r'\\\\server\share\x','///?/C:/x','///'):
        assert result(name)['blocked']=='path begins with more than two slashes',name
    for name in (r'\\.\C:\..\D:\x',r'\\.\UNC\x\..\localhost\c$\x'): # Windows does not read ".." in such a name
        assert 'above the root' in result(name)['blocked'],name
    assert 'device' in result('/proc/cygdrive/tmp/../proc/cygdrive/c/x')['blocked'] and 'device' in result(r'\\.\x\..\C:\x')['blocked']
    assert inside('/c/protected/secret','D:/') and not inside('/protected/secret','D:/')
    prepare('C:/c/notes',2|32,True)
    assert inside('/c/notes/x') and inside(r'\c\notes\x') and inside('../../c/notes/x') and not inside('/c/note')
    for flags in (32,2|32): # Node reads the name of a server without a share as a name on the current drive
        prepare('C:/notes',flags,True)
        for name,cwd in (('//notes','C:/work'),(r'\\notes','C:/work'),(r'/\notes/','C:/work'),(r'\\?\UNC\notes','C:/work'),
                         ('/??/UNC/notes','C:/work'),('c/notes','/'),('notes/x','/c'),('notes/x','C:\\')):
            assert inside(name,cwd),(name,cwd)
        assert not inside('//notes/x') and not inside('//x/notes') and not inside('//notes','D:/')
    for flags in (32,2|32): # the administrative share of a drive is a part of its server, too
        prepare(r'\\srv',flags,True)
        for name,cwd in ((r'\\srv\share\x','C:/'),(r'\\SRV\c$\x','C:/'),('//srv/c$','C:/'),(r'\\?\UNC\srv\d$\x','C:/'),('/??/UNC/srv/c$/x','C:/'),
                         (r'\\srv','C:/'),('x',r'\\srv\c$\work'),('x/../y','//srv/share/work'),(r'\x',r'\\srv\c$\work'),('/c/x',r'\\srv\c$\work')):
            assert inside(name,cwd),(flags,name,cwd)
        for name,cwd in ((r'\\srv2\c$\x','C:/'),(r'\\localhost\c$\srv\x','C:/'),('x','C:/srv'),('C:/x',r'\\srv\c$\work'),('C:/srv','C:/')):
            assert not inside(name,cwd),(flags,name,cwd)
    prepare('C:/',2|32,True)
    assert inside('//.') and inside(r'\\.') and inside(r'\\?\UNC\.') and not inside('//.','D:/')
    prepare('C:/work',2|32,True)
    assert inside('') and inside('.') and not inside('//localhost/c$') and not inside('//localhost/c$/') and inside('//localhost/c$/work')
    prepare('C:/work',2|32|64,True) # an allowed folder
    for name in ('/c/work/x','/tmp/../c/work/x',r'\work\x','x','../x',r'\??\C:\work\x','c:work/x'):
        assert result(name)['decision']=='allowed',name
    for name in ('/c/other/x','/d/work/x','../../x','/c/work/../x',r'\x','//c/work/x',r'\c\work\x',r'\..\c\work\x','c:x','//work','//localhost/c$/work/x'):
        assert inside(name),name
    prepare(r'\\server\share\work',2|32|64,True)
    for name in ('//SERVER/share/work/x',r'\\?\UNC\server\share\work\a\..\x'):
        assert not inside(name),name
    for name in ('//server/share/x','//other/share/work/x','/server/share/work/x'):
        assert inside(name),name
    assert 'above' in result('//server/share/../share/work/x')['blocked']
    assert not inside('a/../x','//server/share/work') and inside('../x','//server/share/work')
    for prefix in ('/**/secret','**/secret'): # on every drive and share
        prepare(prefix,2|32,True)
        for name in ('C:/a/secret/x',r'D:\secret','/d/a/secret',r'\\server\share\a\secret\x','a/secret/x',r'\secret'):
            assert inside(name),(prefix,name)
        assert not inside('D:/a/secret2/x')
    prepare('/**/work',2|32|64,True) # an allowed one only on the drive of the current folder
    assert not inside('C:/a/work/x') and not inside('a/work') and inside('D:/a/work/x') and inside(r'\\server\share\work')
    prepare('/**/secret',2|32,True,part='/**/plans') # an open part too
    assert inside('D:/secret/plans/x') and inside('C:/secret/x') and not inside('C:/secret/plans/x')
    prepare('/**/secret',4,True) # the text as it is counts, too
    assert inside('//stranger/share/secret/../x') and not inside('//stranger/share/x')
    for prefix in ('//server/share',r'\\server\share',r'\\?\UNC\server\share'):
        prepare(prefix,2|32,True)
        assert inside(r'\\server\share\x') and inside('//SERVER/share') and not inside(r'\\server\other\x') and not inside('/server/share/x')
    s=sections(fixture(kind='writes',flags=2))
    s[9][7*24:7*24+8]=pack(len(s[0]),12)
    s[0]+=b'C:/protected\0'
    path.write_bytes(file(s))
    for cmd in ('rm /c/protected/secret','cd /c/protected && rm secret','echo x > /C/protected/secret',
                'cd /cygdrive/C/protected && rm secret','cd / && rm c/protected/secret','cd /c/ && rm protected/secret'):
        assert check(path,call('',command=cmd))['decision']=='denied',cmd
    prepare('/safe',2)
    assert check(path,call('/other\0file')).get('blocked')
    path.write_bytes(change(fixture(kind='exists'),6,1,6))
    assert hit('x')

def plugins(path):
    program=path.parent/'probe'
    log=path.parent/'plugin.log'
    command=[hook,'-rules',path,'-agent','test']
    count=path.parent/'requests'
    def install(body,ms=1500,cap=4096):
        program.write_text('#!/usr/bin/env python3\nimport sys,os,json,time\nx=json.load(sys.stdin)\n'+body+'\n')
        program.chmod(0o700)
        path.write_bytes(fixture(log,flags=1,kind='plugin',plugin=(program,ms,cap)))
    os.environ.update(TG_TEST_UNLISTED='absent',TG_TEST_LISTED='seen')
    install(f'''assert "TG_TEST_UNLISTED" not in os.environ and os.environ["TG_TEST_LISTED"]=="seen"
assert x=={{"tool_guard_plugin":1,"check":"example","settings":{{}},"fields":{{"parameters.x":"abc"}}}}
open({str(count)!r},"a").write("x")
print('{{"match":false}}')''')
    s=sections(path.read_bytes())
    s[5]+=pack(3,0)
    path.write_bytes(change(file(s),4,17,2))
    assert json.loads(run(command,call('abc',other='hidden')))=={'decision':'allow'}
    assert count.read_text()=='x'
    def reason():
        assert 'deny' in json.loads(run(command,call('abc')))
        return json.loads(log.read_text().splitlines()[-1])['rule_results'][0]['details']
    program.write_text(program.read_text()+'# changed\n')
    assert reason()=='plug-in failed: its program has changed since the rules were applied'
    assert count.read_text()=='x'
    program.unlink()
    assert reason()=='plug-in failed: its program cannot be read'
    install('print(json.dumps({"match":True,"detail":"δ<&"+"z"*1024}))')
    assert 'deny' in json.loads(run(command,call('abc')))
    assert json.loads(log.read_text().splitlines()[-1])['rule_results'][0]['details']=='δ<&'+'z'*1024
    broken='it took too long or ended with an error'
    for code,ms,cap,why in [('print(\'{"match":false,"extra":1}\')',5000,80,'no valid answer'),
                            ('print(\'{"match":true,"match":false}\')',5000,80,'no valid answer'),
                            ('print("oops")',5000,80,'no valid answer'),('time.sleep(1)',40,80,broken),
                            ('print(\'{"match":false}\');sys.exit(1)',5000,80,broken),
                            ('print(\'{"match":false}\')',5000,8,broken),
                            ('print(\'{"match":"false"}\')',5000,80,'no valid answer'),
                            ('print(\'{"match":false,"detail":1}\')',5000,80,'no valid answer')]:
        install(code,ms,cap)
        assert reason()=='plug-in failed: '+why,(code,reason())
    install('print(\'{"match":false}\')',5000,16)
    assert 'decision' in json.loads(run(command,call('x'*400000)))

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'policy.tgp'
        bad_files(path)
        fast_paths(path)
        decisions(path)
        hooks(path)
        broken_log(path)
        watch(path)
        paths(path)
        plugins(path)
