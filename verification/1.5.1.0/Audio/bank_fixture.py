from pathlib import Path
import hashlib, struct, sys
import unicorn as uc
from unicorn.x86_const import *
import pefile

exe=Path(sys.argv[1])
assert hashlib.sha256(exe.read_bytes()).hexdigest()=='c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567'
pe=pefile.PE(str(exe))
image=pe.get_memory_mapped_image()
base=pe.OPTIONAL_HEADER.ImageBase
end=0x301f000
u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
u.mem_map(base,(len(image)+4095)&~4095)
u.mem_write(base,image)
u.mem_map(0x3000000,0x20000)
def words(addr,*ns):u.mem_write(addr,struct.pack('<'+'I'*len(ns),*ns))
def get(addr):return struct.unpack('<I',u.mem_read(addr,4))[0]
def table(addr,entries):
    words(addr,1,0)
    data=b''.join(struct.pack('<I',n)+s.encode('ascii')+b'\0' for n,s in entries)+bytes([255])*4
    u.mem_write(addr+8,data)
def call(addr,ecx,args):
    sp=0x301e000
    words(sp,end,*args);u.reg_write(UC_X86_REG_ESP,sp);u.reg_write(UC_X86_REG_ECX,ecx)
    u.emu_start(addr,end,count=20000)
    assert u.reg_read(UC_X86_REG_EIP)==end
    return u.reg_read(UC_X86_REG_EAX)
def text(addr,s):u.mem_write(addr,(s+'\0').encode('utf-16le'))
# Use a one-bucket bank to also exercise real collisions and packed string lengths.
names,states,groupnames,values,pair1,pair2,record=range(0x3000000,0x3007000,0x1000)
words(base+0x155ae2c,names);words(base+0x155ae34,states);words(names+0x304,groupnames)
words(names+0x310,pair1,pair1+16);words(states+8,pair2,pair2+16)
words(pair1,87,1,877,values);words(pair2,87,1,877,record)
table(groupnames,[(88,'xxx'),(877,'life')]);table(values,[(880,'dead'),(879,'alive')])
for i,s in enumerate(['life','alive','dead']):text(0x3009000+i*32,s)
assert call(0x98b570,0,[0x3009000])==877
assert call(0x98cd60,0,[877,0x3009020])==879
assert call(0x98cd60,0,[877,0x3009040])==880
# Skip unrelated audio-monitor notifications, run the original consumer for the no-subscriber group.
def skip(emu,addr,size,data):
    esp=emu.reg_read(UC_X86_REG_ESP)
    emu.reg_write(UC_X86_REG_EAX,0);emu.reg_write(UC_X86_REG_EIP,get(esp));emu.reg_write(UC_X86_REG_ESP,esp+4)
for address in [0x98e990]:
    u.hook_add(uc.UC_HOOK_CODE,skip,begin=address,end=address)
words(record+8,0)
for next_state in [880,879,880,879]:
    call(0x99dea0,states,[877,next_state,1])
    assert get(record+8)==next_state
assert get(0x991920+3*4)==0x9916af

