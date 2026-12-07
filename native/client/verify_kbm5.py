#!/usr/bin/env python3
"""Compiled KBM5 checks. Retail renderer/quad code executes in Unicorn;
Windows, asset lookup, clock, allocation and gameplay models are fixtures.
This is not an in-game visual or performance test.
Usage: verify_kbm5.py Shadowrun.exe candidate.dll baseline.dll probe.dll
"""
import os
if os.environ.get('KBM5_SKIP_INPUT_REGRESSION'):
 exec(compile(open(os.path.join(os.path.dirname(__file__),'verify_kbm3.py')).read().split('\ncount=0\nfor gb')[0], 'verify_kbm3.py', 'exec'))
else:
 from verify_kbm3 import *
import math
ITEMS=[(0,1),(0,5),(0,3),(0,4),(0,2),(0,6),(0,0),(1,19),(1,11),(1,14),(1,16),(2,1),(2,0)]
def floats(u,a,n):return struct.unpack('<'+'f'*n,u.mem_read(a,4*n))
INSTALL_CACHE={}
class Native(Fixture):
 def __init__(self,gb=0x400000):
  self.ready=False;super().__init__(gb)
  self.u.mem_map(0,4096);self.u.mem_map(0x50000000,0x40000);self.u.mem_map(0x51000000,0x2000)
  get=0x10000000+next(s.address for s in self.pp.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'kbm5_test_address')
  self.b=[self.invoke(get,[i]) for i in range(39)]
  get4=0x10000000+next(s.address for s in self.pp.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'kbm4_test_address')
  self.b4=[self.invoke(get4,[i]) for i in range(17)]
  self.w(self.b[23],0x40000900);self.w(self.b4[14],0x40000700);self.w(self.b4[15],0x40000800)
  self.c=0x3000e000;self.w(self.c,gb+0xb5f04c);self.byte(self.c+0xc,1);self.w(self.c+0x18,self.v)
  self.f(self.c+0x10,1,1);self.f(self.c+0xe8,0,0,48,48,0,0,48,48,52,48,6,6,2)
  self.byte(self.v+0x50,1);self.f(self.v+0x46c,0,0,1920,1080,1920,1080)
  self.w(self.v+0x88,0x30014400);self.w(self.v+0x8c,0x30014404)
  self.w(self.v+0x444,0x30014500);self.w(self.v+0x448,0x30014560)
  for i in range(6):self.f(0x30014500+i*16,1,(i+1)/6,0,0.8);self.w(self.c+0xd0+i*4,i)
  self.w(self.c+0x160,0x30013000);self.w(self.c+0x164,0x30013044);self.byte(0x30013012,1)
  self.w(0x30013038,0x30014000);self.w(0x3001303c,0x30014008)
  for i in range(13):self.asset(0x30010000+i*0x100,48,48,0,0,3)
  self.asset(0x30012000,56,56,-4,-4,3) # native frame fixture
  self.asset(0x30012100,3,56,-14,-4,3) # detached left bracket fixture
  self.asset(0x30012200,6,6,0,0,1) # native indicator fixture
  self.w(0x30014000,0x30012000);self.w(0x30014004,0x30012100)
  for offset in (0x130,0x140,0x150):
   self.w(self.c+offset,0x30014010);self.w(self.c+offset+4,0x30014014)
  self.w(0x30014010,0x30012200)
  self.w(gb+0x1542c18,0x30015000);self.w(gb+0xe6deec,0x30015100);self.u.mem_write(0x30015130,struct.pack('<d',10))
  self.w(self.p,0x30015200);self.w(0x30015410,0x40000c00)
  self.owned=set(ITEMS);self.missing=set();self.texturemissing=set();self.techcost=3;self.magiccost=4;self.essence=6;self.charge=1;self.active=False
  self.throw_counts={0:4,1:2};self.lookups=[];self.published=[];self.allocated=0x50000000;self.patches=[];self.logs=[];self.labels=[]
  # x87-return fixture routines; original retail renderer still performs all
  # cost splitting, palette selection, count loops and command construction.
  for va,addr in [(gb+0x480a10,0x30015500),(gb+0x47cdd0,0x30015500),(gb+0x47d020,0x30015504),(0x40000c00,0x30015508)]:
   self.u.mem_write(va,b'\xd9\x05'+struct.pack('<I',addr)+b'\xc3')
  self.ready=True
 def f(self,a,*v):self.u.mem_write(a,struct.pack('<'+'f'*len(v),*v))
 def asset(self,a,w,h,x,y,palette):
  self.byte(a+0x40,1);self.w(a+0x10,a);self.f(a+0x20,0,0,1,1,w,h,x,y);self.w(a+0x48,palette)
 def invoke(self,address,args):
  sp=0x20018000;self.u.mem_write(sp,struct.pack('<'+'I'*(len(args)+1),self.stop,*args));self.u.reg_write(X.UC_X86_REG_ESP,sp);self.u.reg_write(X.UC_X86_REG_EFLAGS,0x202)
  try:self.u.emu_start(address,0,count=4000000)
  except Exception as e:raise RuntimeError(f'{e}; EIP={self.u.reg_read(X.UC_X86_REG_EIP):x}') from e
  assert self.u.reg_read(X.UC_X86_REG_EIP)==self.stop,hex(self.u.reg_read(X.UC_X86_REG_EIP))
  return self.u.reg_read(X.UC_X86_REG_EAX)
 def hook(self,u,a,size,_):
  sp=u.reg_read(X.UC_X86_REG_ESP);args=lambda n:[u32(u,sp+4+i*4) for i in range(n)];ecx=u.reg_read(X.UC_X86_REG_ECX);rel=a-self.gb
  if a==0x40000500 and 0x50000000<=args(1)[0]<0x51002000:
   v=args(3);u.mem_write(v[1],struct.pack('<7I',v[0]&~4095,v[0]&~4095,4,0x40000,0x1000,4,0x20000));self.ret(3,28);return
  if not self.ready:return super().hook(u,a,size,_)
  if a==0x40000700:
   addr,n,mode,old=args(4);self.w(old,0x20)
   if mode==0x40:self.patches.append((addr,n))
   self.ret(4,1);return
  if a==0x40000800:self.ret(3,1);return
  if a==0x40000900:self.ret(0,123);return
  if a==0x40000a00:self.ret(4,0x51000000);return
  if a==self.b[35]:self.ret(0,0x60000000);return
  if a==self.b[36]:self.ret(0,0x40000a00);return
  if a==self.b4[16]:self.logs.append(args(1)[0]);self.ret(0,0);return
  if rel==0x39cee0:self.ret(0,0);return # base UI decoration; frame vector below is real
  if rel==0x39d120:self.f(args(1)[0],100,100);self.ret(1,args(1)[0]);return
  if rel==0x31ea70:self.ret(0,self.p);return
  if rel in (0x38cd70,0x38e570):self.ret(0,0);return
  if rel in (0x3909c0,0x390980,0x390a00):
   item=({0x3909c0:0,0x390980:1,0x390a00:2}[rel],args(1)[0]);assert item in ITEMS,item
   self.lookups.append(item);self.ret(1,0 if item in self.missing else 0x30010000+ITEMS.index(item)*0x100);return
  if rel in (0x3d5fb0,0x3d5e30):
   item=(0 if rel==0x3d5fb0 else 1,args(1)[0]);model=0x30015600
   self.w(model+0x28,1 if self.active else 3);self.byte(model+0x2c,int(self.active))
   self.ret(1,model if item in self.owned else 0);return
  if rel==0x480dc0:self.ret(0,self.techcost);return
  if rel==0x540f80:self.ret(1,self.throw_counts[args(1)[0]]);return
  if rel==0x104b30:self.ret(0,int(ecx-0x10 not in self.texturemissing));return # texture handle available
  if rel==0x9b540:self.w(ecx,u32(u,args(1)[0]));self.ret(1,ecx);return
  if rel==0x2fb5a0:
   q=self.allocated;self.allocated+=0xa0;assert self.allocated<0x50040000;self.ret(0,q);return
  if rel==0x2fb527:
   # Original queue continuation, after displaced pushes.
   cmd=u32(u,sp+12);self.published.append((cmd,bytes(u.mem_read(cmd,0xa0))))
   u.reg_write(X.UC_X86_REG_EDI,u32(u,sp));u.reg_write(X.UC_X86_REG_ESI,u32(u,sp+4));u.reg_write(X.UC_X86_REG_ESP,sp+8);self.ret(1,0);return
  if rel==0x38d000:self.labels.append(args(6));self.ret(6,0);return
  return super().hook(u,a,size,_)
 def install(self,actual=False):
  if not actual and self.gb in INSTALL_CACHE:
   private,entry,queue,values=INSTALL_CACHE[self.gb]
   self.u.mem_write(0x51000000,private);self.u.mem_write(self.gb+0x513d60,entry);self.u.mem_write(self.gb+0x2fb520,queue)
   for i,v in values:self.w(self.b[i],v)
   self.patches=[(self.gb+0x2fb520,7),(self.gb+0x513d60,6)]
   return
  self.invoke(self.b[1],[])
  if u32(self.u,self.b[5]):
   INSTALL_CACHE[self.gb]=(bytes(self.u.mem_read(0x51000000,0x2000)),bytes(self.u.mem_read(self.gb+0x513d60,6)),bytes(self.u.mem_read(self.gb+0x2fb520,7)),[(i,u32(self.u,self.b[i])) for i in [5,6,7,8,9,10,37]])
 def render(self):
  self.f(0x30015500,self.charge,self.magiccost,self.essence);self.lookups=[];self.published=[];self.labels=[];self.allocated=0x50000000
  before=[bytes(self.u.mem_read(a,n)) for a,n in [(self.h,0x694),(self.p,0xf98),(self.owner,0xa8),(self.c,0x190)]]
  result=self.invoke(self.b[0],[self.c])
  assert before==[bytes(self.u.mem_read(a,n)) for a,n in [(self.h,0x694),(self.p,0xf98),(self.owner,0xa8),(self.c,0x190)]],'real gameplay/control state modified'
  return result

def quad_data(f):
 return [data for _,data in f.published if struct.unpack_from('<I',data,0x8c)[0]==1]
def visible(d):return any(v>0 for v in struct.unpack_from('<16f',d,0x20)[3::4])
def handle(d):return struct.unpack_from('<I',d,0x80)[0]
def icons(f):return [d for d in quad_data(f) if 0x30010000<=handle(d)<0x30010d00]

def native_capture(f,index,private):
 f.f(0x30015500,f.charge,f.magiccost,f.essence);f.allocated=0x50000000
 f.w(f.b[14],0);f.w(f.b[13],0);f.w(f.b[12],123);f.w(f.b[11],1)
 if private:
  f.invoke(f.b[21],[f.c,f.h,index,0x30010000+index*0x100,1])
 else:
  slots=bytes(f.u.mem_read(f.h+0x338,48))
  category,item=ITEMS[index]
  for j in range(12):f.w(f.h+0x338+j*4,0xffffffff if j%4!=3 else 0)
  f.w(f.h+0x338+({0:4,1:0,2:8}[category]),item)
  saved=bytes(f.u.mem_read(f.gb+0x513d60,6));f.u.mem_write(f.gb+0x513d60,bytes.fromhex('558bec83e4f8'))
  f.u.reg_write(X.UC_X86_REG_ECX,f.c);f.invoke(f.gb+0x513d60,[])
  f.u.mem_write(f.gb+0x513d60,saved);f.u.mem_write(f.h+0x338,slots)
 f.w(f.b[11],0)
 return [bytes(f.u.mem_read(u32(f.u,f.b[15]+i*4),0xa0)) for i in range(u32(f.u,f.b[14]))]

if __name__=='__main__':
 checks=0
 for gb in (0x400000,0x800000):
  f=Native(gb);f.install();assert u32(f.u,f.b[5])==1
  assert f.patches==[(gb+0x2fb520,7),(gb+0x513d60,6)]
  before=bytes(f.u.mem_read(0x51000000,0x2000));f.install();assert before==bytes(f.u.mem_read(0x51000000,0x2000)) and len(f.patches)==2
  # Verify every unchanged instruction/relocation against the exact supplied PE.
  gp=pefile.PE(str(gamepath));gp.relocate_image(gb);original=gp.get_memory_mapped_image()[0x513d60:0x51496c]
  copied=bytes(f.u.mem_read(0x51000000,len(original)));allowed=set()
  for block in gp.DIRECTORY_ENTRY_BASERELOC:
   for e in block.entries:
    if e.type==3 and 0x513d60<=e.rva<0x51496c:
     off=e.rva-0x513d60;v=struct.unpack_from('<I',original,off)[0]
     expected=0x51000000+(v-(gb+0x513d60)) if gb+0x513d60<=v<gb+0x51496c else v
     assert struct.unpack_from('<I',copied,off)[0]==expected;allowed.update(range(off,off+4))
  redirected={0x914494:f.b[26],0x914590:f.b[27],0x914640:f.b[28],0x9146f0:f.b[28],0x9147a0:f.b[28],0x91434f:f.b[29]}
  for ins in md.disasm(original[:0xbec],gb+0x513d60):
   if ins.bytes[0]!=0xe8 or len(ins.bytes)!=5:continue
   off=ins.address-(gb+0x513d60)
   if off==0x60:continue
   actual=(0x51000000+off+5+struct.unpack_from('<i',copied,off+1)[0])&0xffffffff
   assert actual==redirected.get(ins.address-gb+0x400000,int(ins.op_str,16))
   allowed.update(range(off+1,off+5))
  assert copied[0x60]==0xb8 and struct.unpack_from('<I',copied,0x61)[0]==f.b[17]
  allowed.update(range(0x60,0x65));allowed.update(range(0x4f3,0x4f9))
  assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(original,copied)))
  checks+=1
  assert f.render()==1
  assert [handle(d) for d in icons(f)]==[0x30010000+i*0x100 for i in range(13)]
  assert all(not visible(d) for d in quad_data(f) if handle(d)==0x30012100),'detached bracket survived'
  assert len([d for d in quad_data(f) if handle(d)==0x30012200])==46
  assert len(f.labels)==8 and u32(f.u,f.b[31])==1
  checks+=1
  # Native cost/availability/active and throwable paths must be byte-identical
  # before layout transformation; only fixtures supply model responses.
  for active,cost,essence,techcost,charge in [(False,4,6,3,1),(True,5,2,0,0.5),(False,0,6,0,1)]:
   f=Native(gb);f.install();f.active=active;f.magiccost=cost;f.essence=essence;f.techcost=techcost;f.charge=charge
   for i in range(13):
    private=native_capture(f,i,True);native=native_capture(f,i,False)
    assert private==native,(gb,i,active,cost,essence,techcost,charge,len(private),len(native))
    checks+=1
  for mutation in [lambda f:setattr(f,'focus',0),lambda f:setattr(f,'pad',[0,1167,1167,1167]),lambda f:setattr(f,'dead',1),lambda f:f.byte(f.h+0x67c,1),lambda f:f.w(f.c+0xb0,3),lambda f:f.w(f.c,0x12345678),lambda f:f.missing.add((1,14)),lambda f:f.f(f.v+0x474,float('nan'))]:
   f=Native(gb);f.install();mutation(f);assert f.render()==0 and not f.published
   checks+=1
  f=Native(gb);f.install();assert f.render()==1
  for slot in (1,2):f.w(f.c+0xb0,slot);assert f.render()==1 and not f.published
  f.tick+=251;assert f.render()==0
  f.w(f.c+0xb0,0);assert f.render()==1
  f.pad=[0,1167,1167,1167];f.tick+=251;assert f.render()==0
  checks+=1
  f=Native(gb);f.install();f.owned={(0,1),(1,16)};f.throw_counts={0:0,1:0};f.w(f.h+0x338,16);assert f.render()==1
  for i,d in enumerate(icons(f)):
   alpha=struct.unpack_from('<f',d,0x2c)[0];sat=struct.unpack_from('<f',d,0x90)[0]
   assert math.isclose(alpha,0.8 if i in (0,10) else 0.32,abs_tol=1e-6)
   assert sat==(1 if i in (0,10) else 0)
  frames=[d for d in quad_data(f) if handle(d)==0x30012000 and visible(d)]
  assert len(frames)==17,'equipped border must add exactly four native texture strips'
  checks+=1
  f=Native(gb);f.install();f.texturemissing.add(0x30010300)
  assert f.render()==0 and f.published and all(not visible(d) for d in quad_data(f)),'partial row published'
  assert u32(f.u,f.b[33])==0,'old HUD hidden after failed row'
  checks+=1
  for width,height in [(1920,1080),(2560,1440),(1024,768),(3440,1440)]:
   f=Native(gb);f.install();f.f(f.v+0x46c,0,0,width,height);assert f.render()==1
   ds=[d for d in quad_data(f) if visible(d)];positions=[struct.unpack_from('<8f',d) for d in ds]
   left=min(min(p[::2]) for p in positions);right=max(max(p[::2]) for p in positions)
   assert abs((left+right)/2-width/2)<0.01 and right-left<=width*0.8401
   assert all(0<=min(p[1::2])<=max(p[1::2])<=height for p in positions)
   checks+=1
  for corrupt in (0x513d60,0x513dc1,0x514494,0x51494c,0x2fb520):
   f=Native(gb);f.byte(gb+corrupt,0xcc);f.install(actual=True);assert u32(f.u,f.b[5])==0 and not f.patches and u32(f.u,f.a[2])==1
   checks+=1
 print(f'PASS: {checks} KBM5 renderer/installer scenarios, including 78 byte-identical private/original native command comparisons, 13-item order, dot loops, unowned/active/equipped state, controller/weapon/wheel fallback, row fit, unchanged real gameplay/control memory, relocation and signature rejection')
 print('LIMIT: fixture assets/model responses; base-control decoration skipped; no Windows runtime, real assets, GPU, performance or multiplayer test')
