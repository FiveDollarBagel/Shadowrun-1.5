"""MP1c: apply guest Team.Down fix to the separate merged HD lobby."""
from pathlib import Path
import re,struct,hashlib,json,sys,functools
s=Path(sys.argv[1]).read_text();m=re.search(r'hd1_lobby\[\]=\{(.*?)\};',s,re.S)
b=bytes(int(x,16) for x in re.findall('0x([0-9a-f]{2})',m[1]))
assert hashlib.sha256(b).hexdigest()=='746f028adbd0a2bf0d32a5407e7428cc7056f5bcd09b6b705b90b4e1a1b88b00'
times=[0,60,61,62,66,67,71,72,76,77]
records=b''.join(struct.pack('>IB3sBHf',t,0 if t<=61 else 1,b'\0\0\x32',1 if t<71 else 0,68,0.0 if t==0 else 1.0) for t in times)
assert b.count(records)==1;start=b.index(records);assert start==0x1bc1
out=bytearray(b);changes=[]
for i,t in enumerate(times):
 if t in (66,67,76,77):
  off=start+15*i+9;struct.pack_into('>H',out,off,58);changes.append({'time':t,'offset':off,'from_index':68,'to_index':58})
assert sum(a!=b for a,b in zip(b,out))==4
fnv=lambda data:functools.reduce(lambda h,c:((h^c)*16777619)&0xffffffff,data,2166136261)
assert fnv(b)==0x56b56ced
s=s[:m.start(1)]+','.join('0x%02x'%x for x in out)+s[m.end(1):]
old='{9238,0xb9a11866UL,0x56b56cedUL,2,hd1_lobby}'
assert s.count(old)==1;s=s.replace(old,'{9238,0xb9a11866UL,0x%08xUL,2,hd1_lobby}'%fnv(out))
Path(sys.argv[2]).write_text(s)
print(json.dumps({'size':len(out),'sha256':hashlib.sha256(out).hexdigest(),'fnv':hex(fnv(out)),'changes':changes},indent=2))
