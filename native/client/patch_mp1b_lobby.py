"""Fix only guest Team.NavDown animation values in fingerprinted HOST1 lobby.
Usage: patch_mp1b_lobby.py baseline-host_assets.inc output-host_assets.inc
No XUR counts, sizes, property masks, positions, strings or other assets change.
"""
from pathlib import Path
import hashlib,re,struct,sys,json
src=Path(sys.argv[1]).read_text();m=re.search(r'host_asset_1\[\]=\{(.*?)\};',src,re.S)
b=bytes(int(x,16) for x in re.findall(r'0x([0-9a-f]{2})',m[1]))
assert hashlib.sha256(b).hexdigest()=='b39dde304ceaf881863541ad664b3f7de7bf01990adb6b47b03e6fa07bd35148'
# Ten native Team keyframes, each: BE time32, interpolation8, flags24,
# enabled8, NavDown string-index16, opacity32. Check the whole track.
times=[0,60,61,62,66,67,71,72,76,77];start=0x13be
records=[]
for t in times:
 records.append(struct.pack('>IB3sBHf',t,0 if t<=61 else 1,b'\0\0\x32',1 if t<71 else 0,59,0.0 if t==0 else 1.0))
old=b''.join(records);assert b[start:start+len(old)]==old
new=bytearray(b);changes=[]
for i,t in enumerate(times):
 if t in (66,67,76,77):
  off=start+15*i+9;assert struct.unpack_from('>H',b,off)[0]==59
  struct.pack_into('>H',new,off,49);changes.append({'time':t,'offset':off,'from':'btn_HostOptions','to':'btn_Ready'})
assert sum(x!=y for x,y in zip(b,new))==4
fnv=lambda data:__import__('functools').reduce(lambda h,c:((h^c)*16777619)&0xffffffff,data,2166136261)
assert fnv(b)==0x838e3a8b
out=src[:m.start(1)]+','.join('0x%02x'%x for x in new)+src[m.end(1):]
oldrow='{7002,0xc5212035UL,0x838e3a8bUL,2,host_asset_1}'
assert out.count(oldrow)==1
out=out.replace(oldrow,'{7002,0xc5212035UL,0x%08xUL,2,host_asset_1}'%fnv(new))
Path(sys.argv[2]).write_text(out)
print(json.dumps({'size':len(new),'sha256':hashlib.sha256(new).hexdigest(),'fnv':hex(fnv(new)),'changes':changes},indent=2))
