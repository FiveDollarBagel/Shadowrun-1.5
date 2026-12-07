"""Run the built client and role test probes against the reference x86 game offline."""
import hashlib, hmac, struct, sys
from pathlib import Path
import pefile
from unicorn import UC_HOOK_MEM_INVALID,Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn import x86_const as X
G=0x400000;D=0x10000000;H=0x30000000;stop=H+0xfe000
game,client=map(Path,sys.argv[1:3])
def words(*x):return struct.pack('<'+'I'*len(x),*(n&0xffffffff for n in x))
class VM:
 def __init__(self,dll):
    self.u=Uc(UC_ARCH_X86,UC_MODE_32);self.mem=self.u.mem_write;self.read=lambda a,n:bytes(self.u.mem_read(a,n))
    for p,b in [(game,G),(dll,D)]:
        pe=pefile.PE(str(p));pe.relocate_image(b);self.u.mem_map(b,(pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);self.mem(b,pe.get_memory_mapped_image())
    self.exp={s.name.decode():D+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    self.u.mem_map(H,0x100000);self.mem(H+100,b'\xb8\x10\x27\0\0\xc3')
 def w(self,a,n):self.mem(a,words(n))
 def v(self,a):return int.from_bytes(self.read(a,4),'little')
 def call(self,a,*args):
    sp=H+0xfa000;self.mem(sp,words(stop,*args));self.u.reg_write(X.UC_X86_REG_ESP,sp);self.u.emu_start(a,stop,count=1200000)
    assert self.u.reg_read(X.UC_X86_REG_EIP)==stop,hex(a);return self.u.reg_read(X.UC_X86_REG_EAX)
 def table(self,k,n):return [self.call(self.exp[k],i) for i in range(n)]
 def intercept(self,a,callback):
    def hook(u,pc,size,_):
        sp=self.u.reg_read(X.UC_X86_REG_ESP);callback(sp);self.u.reg_write(X.UC_X86_REG_ESP,sp+4);self.u.reg_write(X.UC_X86_REG_EIP,self.v(sp))
    self.u.hook_add(UC_HOOK_CODE,hook,begin=a,end=a)
 def setup(self):
    self.r=self.table('gu8_probe',54);self.q=self.table('report_probe',43);self.w(self.r[14],G);self.w(self.r[37],1);self.w(self.r[42],H+100)
    con=G+0x153e520;self.w(con,G+0xb3b784);self.w(con+0x68,7)
host,guest=VM(client),VM(client)
for vm in (host,guest):vm.setup()
launch=guest.call(guest.exp['report_probe'],43)
view=guest.call(guest.exp['lobby_rules_probe'],0)
assert launch
r,br=host.r,guest.r
manager=G+0x153e520
state=lambda:guest.call(br[0])
read_ui=lambda:guest.call(view,H+0xa000)
sid=b'GUEST-K1';key=b'PMR4'+bytes(range(28));uid=0x50000001
defaults=[1,0,0,0,0,100,100,100,100,78,90,100,120,1650,909,2000,6500,1111,5050,2500,4]
encode=lambda x:struct.pack('<21H',*x)
host.w(r[17],1);host.w(r[18],1);host.w(r[49],1)
sock=H+0x3200
host.mem(H+0x2100,sid);host.mem(H+0x2200,key)
def offer():
 guest.mem(br[39]+36,sid);guest.mem(br[39]+128,words(uid,0))
 guest.mem(H+0x2240+64,key);guest.call(guest.q[17],H+0x2240)
def sync(seq,values):
 host.mem(r[43],encode(values));bits=host.call(r[4],r[43]);assert host.call(r[48],1,1,bits)==1
 guest.w(br[21]+68,seq);host.call(r[40],H+0x3000,7,H+0x2100,uid,0,seq,bits,H+0x2200)
 guest.mem(H+0x3000,host.read(H+0x3000,112));guest.call(br[41],H+0x3000,sock,14000+seq*2500)
 assert guest.read(br[16],42)==encode(values)
 return bits
def no_rules():
 assert state()==0 and read_ui()==0
def active(bits,values):
 assert state()==bits and read_ui()==2 and guest.read(H+0xa000,42)==encode(values)
def party(handle):
 guest.mem(H+0x3100,b'LOCAL-05');guest.call(br[33],5,H+0x3100,handle)

original='--original' in sys.argv
mode=H+0xb000
def install(vm):
    install,virtq,virtp,flush=vm.q[37],vm.q[30],vm.q[29],vm.q[28]
    for slot,at,code in [(virtq,H+0x900,b"\x8b\x44\x24\x04\x25\x00\xf0\xff\xff\x8b\x54\x24\x08\x89\x02\xc7\x42\x0c\x00\x10\0\0\xc7\x42\x10\x00\x10\0\0\xc7\x42\x14\x40\0\0\0\xb8\x1c\0\0\0\xc2\x0c\0"),
                         (virtp,H+0xa00,b"\xb8\x01\0\0\0\xc2\x10\0"),(flush,H+0xb00,b"\xb8\x01\0\0\0\xc2\x0c\0")]:
        vm.mem(at,code);vm.w(slot,at)
    vm.call(install,G)
    assert vm.read(G+0x11e574,1)==vm.read(G+0x11db0b,1)==b"\xe9"

    vm.u.mem_map(0,4096) # native SEH bookkeeping
    # Team roster predicate returns false for a normal match. The clock, phase
    # virtual, overtime comparison and HUD number formatting run from the EXE.
    vm.mem(G+0x323650,b'\x31\xc0\xc3')
    assert (vm.read(G+0x5044f1,1)==b'\xe9')!=original
def d(vm,a,v):vm.mem(a,struct.pack('<d',v))
def prepare(vm,vt,elapsed,phase=3):
    vm.w(mode,G+vt);vm.w(mode+0xa8,phase);d(vm,mode+0x200,elapsed+30);d(vm,mode+0xd0,30)
    d(vm,mode+0x98,60 if vt==0xb48c84 else 0)
def remaining(vm):
    dest=H+0xf100
    vm.mem(H+0xf000,b'\xb9'+words(mode)+b'\x8b\x01\xff\x90'+words(0x130)+b'\xdd\x1d'+words(dest)+b'\xc3')
    vm.call(H+0xf000)
    return struct.unpack('<d',vm.read(dest,8))[0]
def hud(vm):
    sp=H+0xe0000;vm.u.reg_write(X.UC_X86_REG_ESP,sp);vm.u.reg_write(X.UC_X86_REG_EDI,mode)
    vm.u.emu_start(G+0x5044e1,G+0x50451c,count=100000)
    assert vm.u.reg_read(X.UC_X86_REG_EIP)==G+0x50451c
    return struct.unpack('<ii',vm.read(sp-8,8))
def scoreboard(vm):
    sp=H+0xe0000;row=H+0xfb00
    vm.w(sp+0x19c,row);vm.u.reg_write(X.UC_X86_REG_ESP,sp)
    vm.u.reg_write(X.UC_X86_REG_EBP,mode);vm.u.reg_write(X.UC_X86_REG_ECX,mode)
    vm.u.emu_start(G+0x35fbc2,G+0x35fbe3,count=100000)
    assert vm.u.reg_read(X.UC_X86_REG_EIP)==G+0x35fbe3
    return struct.unpack('<f',vm.read(row+0x3c,4))[0]
def run_authority(vm,target):
    if not hasattr(vm,'clock_break_at'):
        def hit(u,pc,size,_):
            if pc==vm.clock_break_at:u.emu_stop()
        for pc in (G+0x35cf6c,G+0x3507c0):
            vm.u.hook_add(UC_HOOK_CODE,hit,begin=pc,end=pc)
    vm.clock_break_at=target
    vm.u.reg_write(X.UC_X86_REG_ECX,mode);vm.u.reg_write(X.UC_X86_REG_ESP,H+0xe0000)
    vm.u.emu_start(G+0x35cf20,stop,count=100000)
    assert vm.u.reg_read(X.UC_X86_REG_EIP)==target
def expired(vm):
    run_authority(vm,G+0x35cf6c) # retail branches on CF when remaining > 0
    return not (vm.u.reg_read(X.UC_X86_REG_EFLAGS)&1)
def expiry_phase(vm):
    # Supply the score message sink; the original time test, overtime policy
    # and choice of next phase run up to the game's phase change method.
    vm.mem(G+0xe6e30,b'\x31\xc0\xc2\x14\x00')
    vm.mem(G+0x356fa0,b'\xc2\x04\x00')
    run_authority(vm,G+0x3507c0)
    return vm.v(vm.u.reg_read(X.UC_X86_REG_ESP)+4)
for machine in (host,guest):install(machine)
offer();values=defaults.copy();values[-1]=5;sync(1,values)
guest.call(launch);party(200);guest.mem(manager+0xade,sid);guest.w(manager+0xe28,H+0x16500)
for v in (host,guest):prepare(v,0xb486b4,246);assert remaining(v)==54
guest.w(manager+0xe28,0)
assert remaining(host)==54 and not expired(host)
assert remaining(guest)==(-6 if original else 54)
assert hud(guest)==((0,-6) if original else (0,54))
assert scoreboard(guest)==(-6 if original else 54)
print('PASS five-minute host and guest, 4:06 elapsed, lobby pointer unavailable. Guest HUD minutes/seconds =',hud(guest))
if original:sys.exit()
seq=2
for minutes in (1,2,4,5,60):
 values[-1]=minutes;sync(seq,values);seq+=1
 for vt in (0xb486b4,0xb489a4,0xb48c84):
  for elapsed in (minutes*60-1,minutes*60,minutes*60+6):
   for v in (host,guest):
    prepare(v,vt,elapsed)
    left=minutes*60-elapsed
    assert remaining(v)==left and hud(v)==(0,max(left,0)) and scoreboard(v)==max(left,0)
   assert expired(host)==(left<=0)
  assert expiry_phase(host)==(4 if vt==0xb48c84 else 5)
  prepare(host,vt,6,4);assert remaining(host)==(54 if vt==0xb48c84 else -6)
 # The scoped timer also survives a momentarily empty SID in the joined party.
 guest.mem(manager+0xade,bytes(8));prepare(guest,0xb489a4,0);assert remaining(guest)==60*minutes
 guest.mem(manager+0xade,sid)
# Same room, updated settings during the next round. Other rooms, dedicated
# joins, training, teardown, and an old reply all select the four-minute default.
prepare(guest,0xb486b4,0);guest.mem(manager+0xade,b'OTHERKID');assert remaining(guest)==240
guest.mem(manager+0xade,sid);guest.w(br[24],1);assert remaining(guest)==240
guest.w(br[24],0);guest.mem(mode+0x68,b'\1');assert remaining(guest)==240
guest.mem(mode+0x68,b'\0');assert remaining(guest)==3600
guest.call(br[34],200);assert remaining(guest)==240
guest.call(br[41],H+0x3000,sock,200000);assert remaining(guest)==240
print('PASS native host timeout branches in three modes, two clocks, HUD at and past zero, round-end and Raid sudden-death phase selection, 1/2/4/5/60 minutes, room changes and teardown')
