"""Small format writer for exercising the engine without the compiler."""
import hashlib
import json
import struct
from pathlib import Path

NONE = 0xffffffff
WIDTH = [1,1,40,76,72,8,28,20,28,24,4,12,24,16,16,56,24,136]
MASK = 2**64-1

# The data lines for the files that a shell text may write to, and the marks of a patch: the same file as in the compiler.
DATA = json.loads((Path(__file__).resolve().parents[2]/'crates/tg-policy/agents/shell.json').read_text())
SHELL = DATA['shell']+['/home/me']
MARKS = DATA['marks']

def pack(*args):
    return struct.pack('<'+'I'*len(args),*args)

def checksum(b):
    h = [0x9e3779b97f4a7c15,0xc2b2ae3d27d4eb4f,0x165667b19e3779f9,0x27d4eb2f165667c5]
    for i in range(0,len(b),32):
        for k in range(4):
            v = int.from_bytes(b[i+8*k:i+8*k+8],'little')
            n = ((h[k]^v)*0xff51afd7ed558ccd)&MASK
            h[k] = ((n<<29)&MASK)|(n>>35)
    r = len(b)
    for x in h:
        r = ((r^x)*0xc4ceb9fe1a85ec53)&MASK
        r ^= r>>32
    return r

def file(sections,last=None,extra=0):
    """Section `last` is written at the end of the file, and its count says `extra` records more than there are."""
    body = bytearray()
    rows = [0]*36
    for i in sorted(range(18),key=lambda i:i==last):
        s = sections[i]
        assert len(s)%WIDTH[i]==0
        rows[2*i:2*i+2] = 200+len(body),len(s)//WIDTH[i]+(extra if i==last else 0)
        body.extend(s)
        body.extend(bytes(-len(body)%4))
    header = pack(0x32504754,2,200+len(body),0)
    digest = hashlib.sha256(header+bytes(40)+pack(*rows)+body).digest()
    return header+digest+struct.pack('<Q',checksum(body))+pack(*rows)+body

def sections(data):
    return [bytearray(data[a:a+n*w]) for (a,n),w in zip(struct.iter_unpack('<II',data[56:200]),WIDTH)]

def fixture(log='',flags=0,mode=0,system=0,plugin=None,timeout=0,on_error=4,kind='table',negate=False):
    s=[bytearray() for _ in WIDTH]
    def text(x):
        o=len(s[0])
        b=x.encode()
        s[0].extend(b+b'\0')
        return o,len(b)
    empty=text('')
    def indexes(*values):
        offset=len(s[10])//4
        s[10].extend(pack(*values))
        return offset,len(values)
    s[2]+=pack(*text('0.9.0'),*text('sha256:'+'0'*64),*text(str(log)),flags,0,on_error,timeout)
    for i,name in enumerate(['tool_name','tool_group','agent_id','session_id','org_id','envelope_id','cwd','amount','parameters.x','items','joined','other','writes','marked','whole']):
        s[7]+=pack(*text(name),*{7:(1,0),10:(2,32),12:(3,5),13:(4,6),14:(5,0)}.get(i,(0,0)),NONE)
    def node(key,child=NONE,nxt=NONE,fl=0,fields=()):
        s[8].extend(pack(*text(key),fl,child,nxt,*indexes(*fields)))
    node('',1)
    node('tool_name',nxt=2,fl=1,fields=[0])
    node('tool_group',nxt=3,fl=1,fields=[1])
    node('parameters',4,9,1)
    node('x',nxt=5,fields=[8])
    node('items',6,7)
    node('',fl=2,fields=[9,10])
    node('amount',nxt=8,fields=[7])
    node('other',nxt=14,fields=[11])
    node('cwd',nxt=10,fields=[6])
    node('agent_id',nxt=11,fields=[2])
    node('org_id',nxt=12,fields=[4])
    node('session_id',nxt=13,fl=1<<8,fields=[3])
    node('envelope_id',fields=[5])
    node('command',nxt=15,fields=[12,13])
    node('whole',fields=[14])
    for name in ['run','/safe/**/file','0.25','block','other','\n'.join(SHELL),'\n'.join(MARKS),'/protected','HOME','PATH','TG_TEST_LISTED']:
        s[9]+=pack(*text(name))+struct.pack('<dII',0.25 if name=='0.25' else 0.0,int(name=='0.25'),1)
    # Find the byte !. State 2 stays active until the first match.
    s[1]+=bytes(int(i==33) for i in range(256))+struct.pack('<6H',0,0,1,1,2,1)+b'\2'
    s[12]+=pack(0,268,3,2,2,2)
    s[13]+=pack(0,2,0,0)
    s[14]+=pack(1,33,33,1,4,0,0,0)
    s[11]+=pack(8,int(kind=='prog'),0)
    if plugin:
        path,ms,cap=plugin
        digest=hashlib.sha256(Path(path).read_bytes()).hexdigest()
        s[15]+=pack(*text('example'),*text(str(path)),*text(digest),*text('{}'),*indexes(8),8,3,ms,cap)
    leaf={'table':(1,8,0,0,0),'prog':(1,8,0,0,0),'plugin':(10,8,0,0,0),
          'path':(9,8,1,1,2),'cmp':(2,8,2,1,0),'field':(3,8,11,1,0),'in':(4,8,3,2,0),
          'exists':(5,8,0,0,0),'type':(6,8,16,0,0),'size':(7,8,2,0,0),
          'count':(8,9,2,0,0),'join':(2,10,3,1,0),'amount':(2,7,2,3,0),'writes':(9,12,7,1,34),'marked':(9,13,7,1,34)}[kind]
    s[6]+=pack(*leaf,*empty)
    s[5]+=pack(3,0)
    if kind=='writes': # or one of the files is unknown
        s[6]+=pack(6,12,8,0,0,*empty)
        s[5]+=pack(6,1,3,1)
    if negate: s[5]+=pack(4,0)
    s[3]+=pack(*text('sample'),*empty,1,mode,system,0,1,0,0,0,0,0,0,0,1,0,1)
    citation='{"document_id":"","document_title":"","section":"","page":0,"line":0,"excerpt":"Review this call"}'
    head='{"rule_id":"test","rule_name":"Check","policy_id":"sample","policy_version":1,"matched":'
    mid=',"effect":"deny","severity":"","citation":'+citation+',"details":"'
    s[4]+=pack(*text('test'),*text('Check'),*text('Review this call'),*empty,*text(head),*text(mid),*text(citation),0,4,0,len(s[5])//8)
    def answer(head='',tail='',bits=0,code=0):
        return *text(head),*text(tail),bits,code
    s[16]+=pack(*text('native'),*text('run'),*text('general'))
    for name in ['envelope','test','silent']:
        yes=answer('{"decision":"allow"}\n')
        ask=answer('{"ask":"','"}\n')
        deny=answer('{"deny":"','"}\n')
        if name=='silent':
            yes=answer(bits=4)
            ask=deny=answer(tail='\n',bits=3,code=2)
        s[17]+=pack(*text(name),*text('local-agent'),*text('session'),*text('local'),*text('run'),*text('general'),
                    0,1,0,int(name=='envelope'),*yes,*ask,*deny)
    return file(s)

if __name__=='__main__':
    import sys
    Path(sys.argv[1]).write_bytes(fixture(kind=sys.argv[2] if len(sys.argv)>2 else 'table'))
