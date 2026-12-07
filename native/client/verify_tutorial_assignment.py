"""Exercise all six guided chapters' native assignment controls."""
from pathlib import Path
exec(compile(Path(__file__).with_name('verify_tutorial_keys.py').read_text().split('\nfor gb in (0x400000,0x6b0000):')[0], 'lesson_fixture', 'exec'))

class Assignment(Lesson):
 def __init__(self,gb):
  super().__init__(gb)
  self.selected=2
  self.w(gb+0x153f4f8,2)
  self.rule=u32(self.u,gb+0xb5b434+0x24c)
  kr=addresses(self,b'kbm10_test_address',4);ks=addresses(self,b'kbm11_test_address',9)
  for entry,wrapper,cont in [(0x3c4fb0,kr[2],kr[3]),(0x37ebe0,ks[6],ks[7])]:
   site=gb+entry;self.w(cont,site+6)
   self.u.mem_write(site,b'\xe9'+struct.pack('<i',wrapper-site-5)+b'\x90')
 def hook(self,u,a,size,x):
  rel=a-self.gb
  if a==getattr(self,'rule',None):self.ret(1,self.world_ok);return
  # HUD drawing, cursor capture and selected item are UI fixture boundaries.
  # The dispatcher, wheel state setter, assignment method, ownership check
  # call, and slot choice run from the original executable.
  if rel in (0x38ccc0,0x36b240):self.ret(1,0);return
  if rel==0x38cc10:self.ret(0,0x3001b800);return
  if rel in (0x50e160,0x50e120,0x50e1a0,0x50e250,0x50e2c0):
   values={0x50e160:0xffffffff,0x50e120:self.selected,0x50e1a0:0xffffffff}
   self.ret(0,values.get(rel,0));return
  return super().hook(u,a,size,x)
 def wheel(self):return self.callthis(self.gb+0x3c4cf0,self.h,[0,0,0])&255
 def apply_request(self):
  # Represent receipt of the successful native equipment request.
  slot,tech,magic,throw=self.requests[-1]
  for n,value in enumerate((tech,magic,throw)):self.w(self.h+0x338+16*slot+n*4,value)
  self.slots=bytes(self.u.mem_read(self.h+0x338,48))

for gb in (0x400000,0x6b0000):
 f=Assignment(gb)
 assert f.prompt('toggle binding]')=='Key81'
 assert [f.prompt(f'activate binding slot{i}]') for i in range(1,4)]==['1','2','3']
 assert f.prompt('treeOfLifeMagic]')=='Key45' and f.prompt('resurrectionMagic]')=='Key27'
 # Prepare the same cached local HUD context as DrawHelp uses. Its original
 # panel must be visible for the open assignment wheel only.
 hud=addresses(f,b'kbm18_test_address',15)
 for addr,value in [(hud[4],1),(f.b[5],1),(f.b[12],123),(f.b[33],f.v),
                    (f.b[34],f.tick),(hud[10],f.manager),(hud[11],0),
                    (hud[12],1),(hud[13],f.tick)]:
  f.w(addr,value)
 assert f.invoke(hud[0],[f.v])==1
 f.poll_native();f.poll_native([0x51]);assert f.wheel() and f.dispatches[-1][0]==79,(f.wheel(),f.dispatches,f.events)
 assert f.invoke(hud[0],[f.v])==0
 f.poll_native([0x51]);assert f.wheel() and len(f.dispatches)==1
 f.poll_native();f.poll_native([0x1c]);assert f.requests==[(1,0xffffffff,2,0xffffffff)],(f.requests,f.dispatches)
 f.poll_native([0x1c]);assert len(f.requests)==1 and not f.calls
 f.apply_request();f.poll_native();f.poll_native([0x51]);assert not f.wheel()
 f.poll_native();f.callthis(gb+0x423ba0,f.h)
 f.poll_native([0x2d]);assert f.calls==[('magic',2)] and f.events[-1]==(19,66)
 f.poll_native();f.callthis(gb+0x423bb0,f.h)
 f.rebind(13,0xba,0x35);f.rebind(1,0xb4)
 assert f.prompt('toggle binding]')=='Key53' and f.prompt('resurrectionMagic]')=='M5'
 f.poll_native([0x51]);assert not f.wheel()
 f.poll_native();f.poll_native([0x35]);assert f.wheel()
 f.selected=6;f.poll_native();f.poll_native([0x1d]);assert f.requests[-1]==(2,0xffffffff,6,0xffffffff)
 f.apply_request();f.poll_native();f.poll_native([0x35]);assert not f.wheel()
 f.poll_native();f.poll_native([0xb4]);assert f.calls[-1]==('magic',6) and f.dispatches[-1]==(67,0,0,2,0,1)
 assert f.events[-1]==(19,67)
 # Existing profiles where the same key still toggles the legacy assignment
 # menu must receive the physical edge from retail only. No double toggle.
 f.poll_native();f.w(0x3001a464,0x3001b900);f.w(0x3001a468,1)
 f.w(0x3001b900,0x35);f.w(0x3001b904,79)
 before=len(f.dispatches);f.poll_native([0x35]);assert len(f.dispatches)==before and not f.wheel()
 f.w(0x3001a468,0)
 # Focus loss, held entry and native restrictions prevent a buffered open.
 f.poll_native();f.focus=0x9876;f.poll_native([0x35]);f.focus=0x1234
 f.poll_native([0x35]);assert not f.wheel()
 f.poll_native();f.callthis(gb+0x423ba0,f.h);f.poll_native([0x35]);assert not f.wheel()
 f.callthis(gb+0x423bb0,f.h);f.poll_native();f.byte(0x300170a3,0)
 assert f.prompt('toggle binding]')=='OLD';f.poll_native([0x35]);assert not f.wheel()
 f.byte(0x300170a3,1)
 for idx in (1,3,5,7,9,11):
  f.w(gb+0x153f4f8,idx);f.poll_native();f.poll_native([0x35]);assert not f.wheel()
  assert f.prompt('toggle binding]')=='OLD'
 f.byte(f.world+0x68,0);f.poll_native();f.poll_native([0x35]);assert not f.wheel()
 print('PASS guided Chapter 2 menu, numbered assignment, actual Tree and Resurrect slot casts, tutorial notifications, rebound controls, duplicate suppression, action locks, focus and mode isolation at',hex(gb))

 for chapter in range(1,7):
  for variant in range(2):
   f=Assignment(gb)
   f.byte(gb+0x1553f7c,variant)
   f.w(gb+0x153f4f8,2*(chapter-1))
   assert f.prompt('toggle binding]')=='Key81'
   f.poll_native();f.poll_native([0x51]);assert f.wheel()
   assert [f.prompt(f'activate binding slot{i}]') for i in range(1,4)]==['1','2','3']
   for slot,magic in enumerate((5,3,6)):
    f.selected=magic
    f.poll_native();f.poll_native([0x1b+slot])
    assert f.requests[-1]==(slot,0xffffffff,magic,0xffffffff)
    f.apply_request()
   f.poll_native();f.poll_native([0x51]);assert not f.wheel()
   for slot,(key,magic) in enumerate(((0x1c,5),(0x1f,3),(0x1b,6))):
    f.poll_native();f.poll_native([key])
    assert f.calls[-1]==('magic',magic) and f.events[-1]==(19,65+slot)
   before=len(f.dispatches);f.w(gb+0x153f4f8,2*chapter-1)
   f.poll_native();f.poll_native([0x51]);assert not f.wheel() and len(f.dispatches)==before
 print('PASS wheel, numbered assignment and native cast notifications in all six guided chapters, both catalog layouts and six bot matches at',hex(gb))
