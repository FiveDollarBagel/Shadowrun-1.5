#!/usr/bin/env python3
"""Compiled KBM25/native retail integration. Explicit OS/XUI/asset fixtures;
not a live Windows/gameplay/visual test. Args: game candidate baseline probe.
"""
import os,struct,json
os.environ['KBM5_SKIP_INPUT_REGRESSION']='1'
from verify_kbm5 import *

def addresses(f,name,n):
 get=0x10000000+next(s.address for s in f.pp.DIRECTORY_ENTRY_EXPORT.symbols if s.name==name)
 return [f.invoke(get,[i]) for i in range(n)]
class K25(Native):
 def __init__(self,gb=0x400000):
  self.k=None;super().__init__(gb);self.k=addresses(self,b'k25_test_address',36)
  if any(s.name==b'k26_test_address' for s in self.pp.DIRECTORY_ENTRY_EXPORT.symbols):self.w(addresses(self,b'k26_test_address',6)[3],0)
  self.w(self.gb+0x113cdc0,0x30016000);self.w(self.gb+0x1553dcc,0x30017000);self.byte(0x300170a3,1)
  self.w(0x3000b900+0xc,0x30018000);self.values=0x30018000
  self.u.mem_map(0x60000000,0x200000);self.heap=0x60010000;self.handles={};self.props={};self.shown={};self.enabled={};self.native_commits=[];self.setting_writes=[];self.requests=[];self.names=[]
  self.w(self.k[30],0x40001000);self.w(self.a[17],0x40001100)
  self.u.mem_write(self.k[31],b'C:\\Games\\Shadowrun\\Shadowrun_FOV.ini\0')
  self.configs={};self.native_commit=False;self.native_gamepad=True;self.native_mode_calls=[]
  if any(s.name==b'k27_test_address' for s in self.pp.DIRECTORY_ENTRY_EXPORT.symbols):
   self.w(gb+0x153de5c,0x30019000);self.w(0x30019000,0x30019100);self.w(0x30019120,gb+0x10050)
  self.fov=addresses(self,b'mi_test_address',1) if False else None
  # g_fov_base exposed through MI fixture.
  get=0x10000000+next(s.address for s in self.pp.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'mi_test_address')
  self.w(self.invoke(get,[9]),gb)
  self.invoke(self.k[1],[])
 def wide(self,a):
  b=bytearray()
  while a:
   c=bytes(self.u.mem_read(a,2));a+=2
   if c==b'\0\0':break
   b.extend(c)
  return b.decode('utf-16le')
 def asc(self,a):return bytes(self.u.mem_read(a,300)).split(b'\0')[0].decode()
 def alloc(self,n):
  a=self.heap;self.heap+=(n+15)&~15;assert self.heap<0x601f0000;return a
 def hook(self,u,a,size,ctx):
  if self.k:
   sp=u.reg_read(X.UC_X86_REG_ESP);arg=lambda i:u32(u,sp+4+i*4);ecx=u.reg_read(X.UC_X86_REG_ECX);rel=a-self.gb
   if rel==0x10050:
    self.native_mode_calls.append(arg(0));self.ret(1,int(self.native_gamepad));return
   if a==0x40000500 and 0x60000000<=arg(0)<0x60200000:
    u.mem_write(arg(1),struct.pack('<7I',0x60000000,0x60000000,4,0x200000,0x1000,4,0x20000));self.ret(3,28);return
   if a==0x40001000:
    self.setting_writes.append((self.asc(arg(0)),self.asc(arg(1)),self.asc(arg(2)),self.asc(arg(3))));self.ret(4,1);return
   if a==0x40001100:
    val=self.configs.get((self.asc(arg(0)),self.asc(arg(1))),'');u.mem_write(arg(3),val.encode()+b'\0');self.ret(6,len(val));return
   if rel==0x622d0:
    k=arg(1);s=self.alloc(64);u.mem_write(s,(f'Key{k}\0').encode('utf-16le'));self.w(arg(0),s);self.names.append(k);self.ret(2,arg(0));return
   if rel==0x114f:self.ret(0,0);return
   if rel==0x37d060 or rel==0x37d040:self.ret(1,1);return
   if rel==0x37bf20:self.requests.append(tuple(arg(i) for i in range(4)));self.ret(4,0);return
   if rel==0x77bcff:
    h=0x90000+len(self.handles);self.handles[h]=self.wide(arg(0));self.w(arg(1),h);self.props[h]={};self.ret(2,0);return
   if rel==0x775ba6:self.ret(1,arg(0) if arg(0) in self.handles else 0);return
   if rel in (0x781017,0x78353d):self.ret(2,0);return
   if rel==0x781239:self.props[arg(0)]['position']=floats(u,arg(1),3);self.ret(2,0);return
   if rel==0x783298:self.props[arg(0)]['bounds']=floats(u,sp+8,2);self.ret(3,0);return
   if rel==0x781a47:self.props[arg(0)]['text']=self.wide(arg(1));self.ret(2,0);return
   if rel==0x785c4f:self.ret(1,0);return
   if rel==0x775693:self.propname=self.wide(arg(1));self.w(arg(2),123);self.ret(3,0);return
   if rel in (0x785d38,0x785d54,0x785d1c):self.propvalue=arg(1);self.ret(2,0);return
   if rel==0x785da5:self.propvalue=self.wide(arg(1));self.ret(2,0);return
   if rel==0x785e16:self.propvalue=floats(u,arg(1),3);self.ret(2,0);return
   if rel==0x777cf1:self.props[arg(0)][self.propname]=self.propvalue;self.ret(4,0);return
   if rel==0x786215:self.ret(1,0);return
   if rel==0x77bd38:self.handles.pop(arg(0),None);self.ret(1,0);return
   if rel in (0x783508,0x7834db):self.ret(2,0);return
   if rel==0x10e1:self.ret(0,self.alloc(arg(0)));return
   if rel==0x665d0:self.ret(2,self.alloc(arg(0)));return
   if rel==0x66680:self.ret(2,0);return
   if rel==0x58924c:u.mem_write(arg(0),bytes([arg(1)&255])*arg(2));self.ret(0,arg(0));return
   if rel==0x641f0 and not self.native_commit:
    for i in range(14):
     n=self.node_raw(ecx,0x100+i)
     assert not n or u32(u,n+0x14)==u32(u,n+0x18),'extension leaked into native save'
    self.native_commits.append(ecx);self.ret(0,0);return
  return super().hook(u,a,size,ctx)
 def node_raw(self,o,action):
  nil=u32(self.u,o+0x1d4);n=u32(self.u,nil+4)
  while n!=nil:
   key=u32(self.u,n+12)
   if key==action:return n
   n=u32(self.u,n+(0 if action<key else 8))
  return 0
 def node(self,o,action):return self.invoke(self.k[15],[o,action])
 def callthis(self,addr,obj,args=[]):self.u.reg_write(X.UC_X86_REG_ECX,obj);return self.invoke(addr,args)
 def menu(self):
  o=0x60000000;self.w(o+4,0x81000);self.handles[0x81000]='scene';self.props[0x81000]={}
  self.callthis(self.gb+0x66130,o+0x1d0)
  start=self.alloc(18*40);self.w(o+0x1c4,start);self.w(o+0x1c8,start+18*40);self.w(o+0x1cc,start+18*40)
  source=json.loads((Path(__file__).parent/'reference-ui/kbm25-native-rows.json').read_text())
  for i,r in enumerate(source):
   hs=[]
   for n in r['handles']:
    h=0 if not n else 0x82000+i*8+len(hs);hs.append(h)
    if h:self.handles[h]='native';self.props[h]={}
   self.u.mem_write(start+i*40,struct.pack('<10I',*hs,*r['actions'],r['column']))
  # Existing crouch / walk / DPad Move / slot bindings exercise conflicts.
  for action,key in [(26,0x36),(76,0x43),(89,0x47),(65,0x1b),(66,0xb3),(67,0x1d),(79,0x3a)]:
   self.callthis(self.gb+0x65650,o,[action,0,key])
  return o
 def poll_native(self,keys=(),modifiers=()):
  self.u.mem_write(self.values,bytes(0xba*4))
  for k in keys:self.f(self.values+k*4,1)
  # Original fixture also verifies native slot records remain untouched.
  self.poll(modifiers)

checks=0
for gb in (0x400000,0x880000):
 f=K25(gb);assert f.invoke(f.k[0],[])==0;f.pad=[0]*4;assert f.invoke(f.k[0],[])==0;checks+=2
 f.byte(0x300170a3,0);assert f.invoke(f.k[0],[])==5;f.pad=[1167]*4;assert f.invoke(f.k[0],[])==5;checks+=2
 f.byte(0x300170a3,1)
 for key,expected in [(0x2d,('magic',2)),(0x1b,('magic',6)),(0x1f,('magic',3)),(0x1c,('magic',5)),(0xb1,('magic',1)),(0x20,('magic',0)),(0x47,('throw',1)),(0x3b,('throw',0)),(0x1e,('magic',4))]:
  for held in [(),(0x36,),(0x43,),(0x36,0x43)]:
   f=K25(gb);f.poll_native();f.poll_native((key,*held),[0x11] if 0x36 in held else [])
   assert f.calls==[expected],(key,held,f.calls,f.last());checks+=1
 # Alt + vision equips even while crouching / walking; Shift alone never equips.
 f=K25(gb);f.poll_native();f.poll_native([0x51,0x48,0x36,0x43],[0x11,0x10,0x12]);assert f.requests==[(0,14,0xffffffff,0xffffffff)];checks+=1
 f=K25(gb);f.byte(0x300170a3,0);f.poll_native();f.poll_native([0xb1]);assert not f.calls;checks+=1
 f=K25(gb);f.poll_native([0xb1]);assert not f.calls;f.poll_native();f.poll_native([0xb1]);assert f.calls==[('magic',1)];checks+=1
 # Rebinding both columns, unbound, profile isolation and persistence paths.
 f=K25(gb);f.w(f.k[5]+4*8,0xba);f.w(f.k[5]+4*8+4,0xb4);f.poll_native();f.poll_native([0xb4]);assert f.calls==[('magic',1)];checks+=1
 assert f.invoke(f.k[4],[f.k[5]])==1 and len(f.setting_writes)==28
 assert f.setting_writes[0][0]=='KeyboardUser0' and f.setting_writes[0][3]=='C:\\Games\\Shadowrun\\Shadowrun_Controls.ini';checks+=1
 # Execute transplanted native HUD renderer, retaining gameplay object bytes.
 f=K25(gb);f.install(actual=True);assert u32(f.u,f.b[5])
 f.w(f.k[19],f.v);f.w(f.k[20],1);f.f(f.k[22],.9,.7,.2,1);f.w(f.v+0x8c,0x30014418)
 assert f.render()==1;assert u32(f.u,f.k[23])==1;assert len(f.labels)==13,(len(f.labels),f.labels)
 assert all(x[0]==5 and x[5]==0x3f800000 for x in f.labels);checks+=1
 caps=[d for d in quad_data(f) if handle(d)==0x30012100 and visible(d)];assert len(caps)==2,len(caps)
 left,right=caps;lx=floats(f.u,f.published[0][0],2) if False else struct.unpack_from('<8f',left)
 rx=struct.unpack_from('<8f',right);assert lx[0]<rx[0] and lx[2]>lx[0] and rx[2]>rx[0];checks+=1
 # Actual native red-black map insertion/conflict reassignment, native vector
 # growth and extension draft logic. UI/OS allocation calls are fixtures.
 f=K25(gb);o=f.menu();assert f.invoke(f.k[33],[o])==1
 assert (u32(f.u,o+0x1c8)-u32(f.u,o+0x1c4))//40==56;checks+=1
 for action in (65,66,67,79):
  n=f.node(o,action);assert n and u32(f.u,n+0x14)==u32(f.u,n+0x18);checks+=1
 for action,key in ((26,0x36),(76,0x43)):
  n=f.node(o,action);assert u32(f.u,u32(f.u,n+0x14))==key;checks+=1
 # Native assignment moves a used ability key to an ordinary action.
 f.callthis(gb+0x65650,o,[26,1,0xb1]);n=f.node(o,0x104);assert u32(f.u,n+0x18)==u32(f.u,n+0x14);checks+=1
 before=bytes(f.u.mem_read(f.k[5],112));assert u32(f.u,f.k[5]+4*8)==0xb1 # draft has not committed
 f.callthis(f.k[14],o);assert u32(f.u,f.k[5]+4*8)==0xba and len(f.native_commits)==1;checks+=1
 f.invoke(f.k[13],[o,1]);n=f.node(o,0x104);assert u32(f.u,u32(f.u,n+0x14))==0xb1;checks+=1
 # Actual retail conflict lookup locates the new ability's native label.
 out=0x60003000;f.callthis(gb+0x61880,o,[out,0x104]);idx=u32(f.u,out);cat=u32(f.u,out+4)
 assert cat==3 and idx>=18;row=u32(f.u,o+0x1c4)+idx*40;assert f.props[u32(f.u,row+16)]['text']=='Teleport';checks+=1
 f.invoke(f.k[9],[]);assert u32(f.u,f.k[28])==1;checks+=1
 print(f'PASS KBM25 at {gb:#x}: native mode/input, Ctrl/Shift, Alt equip, defaults, HD ammo parameters, mirrored native caps, native menu map/conflicts/commit isolation',flush=True)
print(f'PASS {checks} checks. Windows UI interaction, HD visuals and multiplayer timing require in-game testing.')
