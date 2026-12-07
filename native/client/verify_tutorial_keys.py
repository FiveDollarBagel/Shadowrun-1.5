"""Run the compiled candidate against the retail slot dispatcher in the x86 fixture."""
from pathlib import Path
exec(compile(Path(__file__).with_name('verify_kbm25.py').read_text().split('\nchecks=0\n')[0], 'fixture25', 'exec'))

class Lesson(K25):
 def __init__(self,gb):
  self.events=[];self.dispatches=[];self.original_labels=[]
  super().__init__(gb)
  self.tk=addresses(self,b'tk1_probe',11)
  self.controller=0x3001a000
  self.w(self.world,gb+0xb5b434)
  self.byte(self.world+0x68,1)
  self.w(self.ui,gb+0xb431dc)
  self.catalog=0x3001c000
  self.w(self.world+0x210,0x10008)
  self.w(gb+0xde8cf0+8*8,0x3001f000);self.w(gb+0xde8cf4+8*8,0x10008)
  self.w(self.ui+0xc8,0x10007)
  self.w(gb+0xde8cf0+7*8,self.catalog);self.w(gb+0xde8cf4+7*8,0x10007)
  self.maps=0x3001d000
  self.entries=[]
  for variant,offset in enumerate((0xac,0x7c)):
   start=self.maps+variant*0x100
   self.w(self.catalog+offset,start);self.w(self.catalog+offset+4,start+12*4)
   entries=[]
   for index in range(12):
    i=index+variant*12
    item=0x3001d200+0x20*i;entry=0x3001d600+0x60*i
    self.w(start+4*index,item);self.w(item+0x18,entry)
    self.byte(entry+0x41,1);self.byte(entry+0x42,index%2);self.w(entry+0x48,1+index//2)
    entries.append(entry)
   self.entries.append(entries)
  self.w(gb+0x153f4f8,0);self.w(gb+0x153f4fc,0);self.byte(gb+0x1553f7c,0)

  self.w(self.h+0x2e0,0x10005)
  self.w(self.controller,gb+0xb4aa64)
  self.w(self.controller+0x10,0x10001);self.w(self.controller+0x20,0x10006)
  for i,obj in ((5,self.controller),(6,0x3001a400)):
   self.w(gb+0xde8cf0+i*8,obj);self.w(gb+0xde8cf4+i*8,0x10000+i)
  self.w(0x3001a400,0x3001a500);self.w(0x3001a550,gb+0x1400)
  self.w(self.h+0x33c,1);self.w(self.h+0x348,14);self.w(self.h+0x358,11)
  self.slots=bytes(self.u.mem_read(self.h+0x338,48))
  self.w(self.gb+0xe79074,0x3001b000)
  self.unbound=self.alloc(40);self.u.mem_write(self.unbound,'[UNMAPPED]\0'.encode('utf-16le'))
 def hook(self,u,a,size,x):
  sp=u.reg_read(X.UC_X86_REG_ESP);arg=lambda i:u32(u,sp+4+i*4)
  rel=a-self.gb
  if rel==0xec4e0:
   assert u.reg_read(X.UC_X86_REG_ECX)==0x3001b000 and arg(0)==0x30016008
   self.ret(1,self.h);return
  if a==0x40001300:
   n=arg(2);left=self.wide(arg(0))[:n];right=self.wide(arg(1))[:n]
   self.ret(0,int(left!=right));return
  if rel==0x39b530:
   self.dispatches.append(tuple(arg(i) for i in range(6))) # execute real dispatch
  if rel==0x352110:self.ret(1,self.world_ok);return
  if rel in (0x1400,0x352150):self.ret(0,1);return
  if rel in (0x11dd00,):self.ret(0,0);return
  if rel in (0x3c5260,0x566050):self.ret({0x3c5260:4,0x566050:1}[rel],0);return
  if rel==0xefe20:self.events.append((u32(u,arg(0)+4),u32(u,arg(0)+16)));self.ret(0,0);return
  if rel==0x3d8410:self.calls.append(('tech',arg(1)));self.ret(2,1);return
  if rel==0x36c420:
   self.original_labels.append(self.wide(arg(1)));self.w(self.gb+0x155419c,self.unbound)
   self.u.mem_write(arg(2),'OLD\0'.encode('utf-16le'));self.ret(0,arg(1)+2*self.original_labels[-1].find(']'));return
  return super().hook(u,a,size,x)
 def prompt(self,token,cap=40):
  s=self.alloc(160);out=self.alloc(100);self.u.mem_write(s,(token+' Next\0').encode('utf-16le'))
  cursor=self.invoke(self.tk[0],[0,s,out,cap])
  assert cursor==s+2*token.index(']')
  return self.wide(out)
 def rebind(self,i,first,second=0xba):
  self.w(self.k[5]+8*i,first);self.w(self.k[5]+8*i+4,second)
  self.w(self.k[7],u32(self.u,self.k[7])+1)

for gb in (0x400000,0x6b0000):
 f=Lesson(gb)
 assert f.invoke(f.tk[2],[]) and f.invoke(f.tk[4],[f.h])==1
 # Install the production slot wrapper in this emulated image. The helper
 # checks are at the same relative address used by the real installer.
 ks=addresses(f,b'kbm11_test_address',9)
 # The probe exposes the deployed slot wrapper and its continuation.
 f.w(ks[7],gb+0x37ebe6)
 site=gb+0x37ebe0; f.u.mem_write(site,b'\xe9'+struct.pack('<i',ks[6]-site-5)+b'\x90')
 assert f.prompt('activate binding slot1]')=='M2' # before any mouse callback
 # Use the actual retail wheel-lock setter and open-state predicate.
 f.callthis(gb+0x423ba0,f.h)
 assert bytes(f.u.mem_read(f.h+0x67c,2))==bytes([0,1])
 assert f.callthis(gb+0x3c4cf0,f.h,[0,0,0])&255==0
 f.poll_native()
 for index,key,slot,expected in [(4,0xb1,0,('magic',1)),(9,0x46,2,('tech',11)),(12,0x48,1,('tech',14))]:
  f.poll_native([key]);assert f.last()[37:40]==[0,1,1],f.last()
  f.poll_native([key]);f.poll_native()
  assert f.dispatches[-1]==(65+slot,0,0,2,0,int(key==0xb1)),f.dispatches
  assert f.calls[-1]==expected and f.events[-1]==(19,65+slot),(f.calls,f.events)
 assert len(f.calls)==3 and len(f.events)==3
 # Native slot lock keeps even the lesson dispatcher from casting.
 f.w(f.p+0xb88,1<<14);f.poll_native([0x46]);f.poll_native()
 assert len(f.calls)==3
 f.w(f.p+0xb88,0);f.rebind(9,0xba,0x35)
 f.poll_native([0x46]);f.poll_native();assert len(f.calls)==3
 f.poll_native([0x35]);f.poll_native();assert f.calls[-1]==('tech',11) and len(f.calls)==4
 assert f.prompt('gliderTech]')=='Key53'
 f.invoke(f.tk[5],[])
 assert u32(f.u,f.tk[6])==1
 site=gb+0x1667bc
 assert site+5+struct.unpack('<i',f.u.mem_read(site+1,4))[0]==f.tk[0]
 # Enter the actual rich-text parser for a Glider token; it reaches the
 # patched CALL and returns the closing bracket to the surrounding parser.
 ctx=f.alloc(0x300);ts=f.alloc(64);outp=f.alloc(4)
 f.u.mem_write(ts,'gliderTech] again\0'.encode('utf-16le'))
 # The retail parser compares built-in tokens with the CRT's wcsncmp.
 f.w(gb+0x158b524,0x40001300)
 assert f.callthis(gb+0x1664c0,ctx,[ts,outp])==ts+20
 assert f.wide(u32(f.u,outp))=='Key53'
 assert f.prompt('activate binding slot1]')=='M2'
 assert f.prompt('activate binding slot3]',3)=='Ke'
 assert f.prompt('jump]')=='OLD'
 f.rebind(9,0xba);assert f.prompt('gliderTech]')=='[UNMAPPED]'
 # Retail equipment requests and the scripted teleport slot survive idle cleanup.
 assert f.invoke(f.tk[9],[f.h,gb+0x359606])==0
 for _ in range(4):f.tick+=600;f.invoke(f.tk[8],[f.h,f.tick])
 assert not f.requests
 f.byte(0x300170a3,0);assert f.prompt('gliderTech]')=='OLD' # gamepad
 f.byte(0x300170a3,1);f.w(f.world,0x3000b000);assert f.prompt('gliderTech]')=='OLD'
 assert f.invoke(f.tk[9],[f.h,gb+0x359606])==1
 calls_before=len(f.calls)
 f.poll_native();f.poll_native([0xb1])
 assert len(f.calls)==calls_before and f.last()[3]==7 # multiplayer + closed locked wheel
 f.callthis(gb+0x423bb0,f.h);f.poll_native();f.poll_native([0xb1])
 assert f.calls[-1]==('magic',1) and len(f.calls)==calls_before+1 and len(f.dispatches)==5
 # A truly open wheel and an unrelated spell stay blocked. Closing the
 # wheel while holding a key cannot replay it until release and a new press.
 f.w(f.world,gb+0xb5b434);f.callthis(gb+0x423ba0,f.h);f.poll_native()
 f.poll_native([0x1c]);assert f.last()[3]==7
 f.poll_native();f.poll_native([0x51,0x48])
 assert not f.requests and not f.callthis(gb+0x3c4cf0,f.h,[0,0,0])&255
 f.poll_native()
 f.byte(f.h+0x67c,1)
 assert f.callthis(gb+0x3c4cf0,f.h,[0,0,0])&255==1
 before=len(f.dispatches);f.poll_native([0xb1]);assert len(f.dispatches)==before
 f.byte(f.h+0x67c,0);f.poll_native([0xb1]);assert len(f.dispatches)==before
 f.poll_native();f.poll_native([0xb1]);assert len(f.dispatches)==before+1 and f.last()[37:40]==[0,1,1]
 # A real lesson still has to grant the requested ability before it can run.
 f.w(f.h+0x33c,0xffffffff);f.slots=bytes(f.u.mem_read(f.h+0x338,48))
 f.poll_native();f.poll_native([0xb1]);assert f.last()[3]==27 and f.last()[39]==0 and len(f.dispatches)==before+1
 print('PASS closed locked wheel, genuinely open wheel, neutral arming, unassigned slot, retail tutorial dispatcher, lesson notifications, equipped slot, remap, held key, native lock, localized token cursor, cleanup, gamepad and multiplayer at',hex(gb))

 # Both choices share the same chapter, world and player. Change only the map
 # selection. The original catalog lookup must agree with the replacement.
 b=Lesson(gb)
 b.callthis(gb+0x423ba0,b.h)
 for variant in range(2):
  b.byte(gb+0x1553f7c,variant)
  for index in range(12):
   sel=gb+0x153f4f8
   assert b.callthis(gb+0x3449e0,b.catalog,[sel,1+index//2,index%2])==sel
   assert u32(b.u,sel)==index and u32(b.u,sel+4)==0
   assert b.callthis(gb+0x344f60,b.catalog,[gb+0x153f4f8])==b.entries[variant][index]
   assert bool(b.invoke(b.tk[2],[]))==(index%2==0)
   b.poll_native();b.poll_native([0xb1])
   assert b.last()[3]==0 and b.last()[40]==1+index%2,b.last()
   assert b.calls[-1]==('magic',1) and len(b.dispatches)==variant*6+index//2+1
   b.poll_native()
 # The bot match has no legacy ability assignments. All ordinary profile
 # bindings remain available, including equipment after the native slot is set.
 for offset in (0x33c,0x348,0x358):b.w(b.h+offset,0xffffffff)
 b.slots=bytes(b.u.mem_read(b.h+0x338,48))
 jobs=[(0x2d,'magic',2),(0x1b,'magic',6),(0x1f,'magic',3),(0x1c,'magic',5),
       (0xb1,'magic',1),(0x20,'magic',0),(0x47,'throw',1),(0x3b,'throw',0),
       (0x1e,'magic',4),(0x46,'tech',11),(0x1d,'tech',19),(0x45,'tech',16),(0x48,'tech',14)]
 dispatches=len(b.dispatches)
 for action,(key,kind,ability) in enumerate(jobs):
  if kind=='tech':
   b.w(b.h+0x358,ability);b.slots=bytes(b.u.mem_read(b.h+0x338,48))
  before=len(b.calls)
  b.poll_native();b.poll_native([key])
  assert b.last()[3]==0 and b.last()[40]==2 and b.last()[4]==action,b.last()
  assert b.calls[before:]==[(kind,ability)] and len(b.dispatches)==dispatches
  b.poll_native([key]);assert len(b.calls)==before+1
 # A bot match uses normal equip, focus, wheel and pawn restrictions.
 b.poll_native();b.poll_native([0x51,0x46]);assert b.requests[-1]==(0,11,0xffffffff,0xffffffff),b.requests
 b.poll_native();b.byte(b.h+0x67c,1);b.poll_native([0x1c]);assert b.last()[3]==7
 b.byte(b.h+0x67c,0);b.poll_native()
 b.w(b.p+0xb88,1<<11);b.poll_native([0xb1]);assert b.last()[3]==28
 b.w(b.p+0xb88,0);b.poll_native()
 b.focus=0x999;b.poll_native([0xb1]);assert b.last()[3]==3
 b.focus=0x1234;b.poll_native()
 before=len(b.calls)
 b.callthis(gb+0x423bb0,b.h)
 b.w(gb+0x153f4f8,0);b.w(gb+0x153f4fc,0x80000000)
 assert not b.invoke(b.tk[2],[]) and b.invoke(b.tk[9],[b.h,gb+0x359606])==0
 b.poll_native();b.poll_native([0xb1])
 assert b.last()[3]==31 and b.last()[40]==3 and len(b.calls)==before
 b.w(gb+0x153f4f8,11);b.w(gb+0x153f4fc,0);b.poll_native();b.poll_native([0xb1])
 assert b.calls[before:]==[('magic',1)]
 # A regular game with the same catalog still selects the regular input path.
 b.byte(b.world+0x68,0)
 b.poll_native();b.poll_native([0xb1]);assert b.last()[40]==0 and b.last()[3]==0
 print('PASS 6 guided / bot chapter pairs, both catalog layouts, retail map lookup, immediate mode switches, 13 bot-match hotkeys, equipment, focus, action locks, loading and normal matches at',hex(gb))
