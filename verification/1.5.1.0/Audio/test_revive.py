"""Exercise the same stale native camera overlay against .10 and the candidate.

Uses the historical DeathAudio fixture's mapped retail game and compiled shipping DLL.
The fixture supplies players, camera, clock, bank records and Windows calls. Runs
the actual per-target network-ID and owner lookup, accepted spell target callback,
health reads/writes, camera overlay tick and shipping observer/queue consumer. It
omits rendering, roster exchange and the ordinary bind handoff in the failure case.
"""
import argparse
import struct
import sys
from pathlib import Path

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('fixture',type=Path)
parser.add_argument('exe',type=Path)
parser.add_argument('dll',type=Path)
parser.add_argument('symbols',type=Path)
parser.add_argument('bank',type=Path)
parser.add_argument('--original',action='store_true')
a=parser.parse_args()
published=a.original
sys.path.insert(0,str(a.fixture.resolve()))
source=(a.fixture/'test_candidate.py').read_text()
setup=source[:source.index("baseline='--baseline'")]
# The historical runner snapshots/reset-patches only its two optional hooks while
# testing signature mismatch. Restore this third game call in that snapshot too.
setup=setup.replace('module_snapshot=bytes(', 'revive_call_snapshot=bytes(u.mem_read(0x8682c3,5))\n    module_snapshot=bytes(')
setup=setup.replace('u.mem_write(db,module_snapshot)','u.mem_write(0x8682c3,revive_call_snapshot)\n    u.mem_write(db,module_snapshot)')
sys.argv=[sys.argv[0],str(a.exe),'-',str(a.dll),str(a.dll),str(a.bank),'--shipping','--symbols',str(a.symbols)]
exec(compile(setup,str(a.fixture/'test_candidate.py'),'exec'))
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI

site=0x8682c3
assert (site+5+struct.unpack('<i',bytes(u.mem_read(site+1,4)))[0]==0x71ea70)==published
const=lambda n:struct.unpack('<I',struct.pack('<f',n))[0]
sp=0x301d800
caster=scratch+0xb000
empty=scratch+0xc200
resource=scratch+0xc400
vector=scratch+0xc550
ids=scratch+0xc580
replacement=scratch+0x10000
remote=scratch+0x12000
off_human=scratch+0x14000
spell_model=scratch+0x16000
cast_id=register(caster,15)
overlay_id=register(resource,16)
words(resource+12,5)
words(vector,ids)
words(caster+0x8f0,empty)
words(empty,empty,empty,empty)
u.mem_write(empty+0x15,b'\1')
other_id=register(off_human,17)
words(off_human,0xf4b874)
for address,slot,owner in [(replacement,18,human_id),(remote,19,other_id)]:
    u.mem_write(address,bytes(u.mem_read(f.body,0xfa0)))
    register(address,slot)
    words(address+0xf90,owner)

def apply(pawn, owner, expect_accept=True):
    # Start inside the retail BipedResurrectionChange per-target loop. A vector
    # entry contains a 16-bit local entity slot. Its full owner ID comes from the pawn.
    target_id=get(pawn+4)
    words(ids,target_id&65535)
    words(sp+0x1c,caster)
    words(sp+0x20,spell_model)
    f.fragment(0x8680c8,0x868152 if expect_accept else 0x8687a8,{UC_X86_REG_EAX:0,UC_X86_REG_EDX:vector})
    if not expect_accept:return
    assert u.reg_read(UC_X86_REG_ESI)==pawn and u.reg_read(UC_X86_REG_EDI)==owner
    words(sp+0x28,spell_model)
    words(pawn+0x314,cast_id)
    # Continue after optional award/host-only replication handling, through the
    # shipping hook on the original lookup, which must return the prior caster.
    f.fragment(0x8682a2,0x8682c8,{UC_X86_REG_ESI:pawn})
    assert u.reg_read(UC_X86_REG_EAX)==caster

def alive(pawn=f.body,value=100):
    call(0x8dc5d0,pawn,[const(value)])

def set_health_then_bind(pawn):
    words(human+0x11c,get(pawn+4))
    alive(pawn)
    if pawn==f.body:f.same_body()
    assert call(0x77e2a0,human,[]) & 255 == 0

def overlay():
    return tuple(get(f.camera+offset) for offset in (0x45c,0x468,0x46c))

def advance(n):
    for _ in range(n):
        call(0x56cef0,f.camera+0x450,[const(.25)])
        ticks(1)

def begin(observe_dead=True):
    words(human+0x11c,f.body_handle)
    u.mem_write(human+0x219,b'\1')
    alive(value=0 if observe_dead else 100)
    call(0x72a1c0,f.camera,[resource,0])
    assert_life('dead',['dead'])
    assert overlay()==(overlay_id,const(1),0)
    advance(3)
    assert_life('dead',[])

def end():
    f.handoff()
    assert_life('alive',['alive'])
    alive()
    advance(2)
    f.drain()

def unchanged(n=8):
    advance(n)
    assert_life('dead',[])

for new, order in [(False,'before'),(True,'before'),(True,'after')]:
    begin()
    which=replacement if new else f.body
    if order=='before':
        set_health_then_bind(which)
        advance(1)
    apply(remote,off_human)
    apply(which,human)
    apply(which,human)
    if order=='after':set_health_then_bind(which)
    advance(4)
    assert overlay()==(overlay_id,const(1),0)
    if published:
        unchanged(120)
    else:
        assert_life('alive',['alive'])
        advance(5)
        assert_life('alive',[])
        smoke_action(cast_action)
        assert_life('dead',[])
        advance(3)
        assert_life('alive',['alive'])
    end()
    print(('REPRODUCED .10 stale' if published else 'PASS recovery and late bank action'), 'replacement' if new else 'same-pawn',order)
if published:sys.exit(0)

begin()
apply(remote,off_human)
set_health_then_bind(f.body)
unchanged()
end()
print('PASS another player only')
begin()
apply(f.body,human)
unchanged(30)
set_health_then_bind(f.body)
unchanged()
end()
print('PASS failed or interrupted revive expires')
begin(False)
apply(f.body,human)
unchanged()
end()
print('PASS missing actual death and ordinary camera')
for offset,label in ((0x219,'unbound'),(0x220,'spectator')):
    begin()
    apply(f.body,human)
    set_health_then_bind(f.body)
    u.mem_write(human+offset,b'\0' if offset==0x219 else b'\1')
    unchanged()
    u.mem_write(human+offset,b'\1' if offset==0x219 else b'\0')
    end()
    print('PASS',label)
begin()
apply(f.body,human)
set_health_then_bind(f.body)
words(f.body+0x984,const(.5))
unchanged()
words(f.body+0x984,0)
end()
print('PASS local Smoke and fade')
begin()
apply(f.body,human)
set_health_then_bind(f.body)
call(0x72a1c0,f.camera,[replacement,0])
assert_life('dead',['dead'])
unchanged()
end()
print('PASS later death and changed camera')
begin()
apply(f.body,human)
set_health_then_bind(f.body)
words(app+0x44,cam_id)
unchanged()
words(app+0x44,0)
end()
print('PASS secondary active camera')

# Normal dead-view input can be suspended. Deliver the real network target
# while the owner's prior, still-attached body is dead, before any observer tick.
words(human+0x11c,f.body_handle)
alive(value=0)
call(0x72a1c0,f.camera,[resource,0])
assert_life('dead',['dead'])
apply(replacement,human)
set_health_then_bind(replacement)
advance(3)
assert_life('alive',['alive'])
end()
print('PASS dead observed at the target notification without a dead HUD/input poll')

# Camera events sometimes have no audio callback: the authored event constitutes
# the pending dead mix. Only an actual local death + original target can recover.
words(human+0x11c,f.body_handle)
alive(value=0)
u.mem_write(f.audio+13,b'\0')
call(0x72a1c0,f.camera,[resource,0])
u.mem_write(f.audio+13,b'\1')
smoke_action(cast_action)
assert_life('dead',[])
assert get(pending_p)==0
advance(2)
apply(replacement,human)
set_health_then_bind(replacement)
advance(3)
assert_life('alive',['alive'])
end()
print('PASS authored dead mix with missing camera audio')

begin()
apply(replacement,human)
set_health_then_bind(replacement)
read=f.read_offset
words(f.write_offset,2048)
denials=[]
def refuse(emu,_addr,_size,_user):
    esp=emu.reg_read(UC_X86_REG_ESP)
    assert get(esp+8)==2048
    denials.append(1)
    emu.reg_write(UC_X86_REG_EAX,0)
    emu.reg_write(UC_X86_REG_EIP,get(esp))
    emu.reg_write(UC_X86_REG_ESP,esp+4)
fault=u.hook_add(unicorn.UC_HOOK_CODE,refuse,begin=0x9d9090,end=0x9d9090)
advance(12)
assert len(denials)==3
u.hook_del(fault)
words(f.write_offset,read)
advance(20)
assert_life('alive',['alive'])
end()
print('PASS original queue retry after three rejected submissions')

begin()
apply(replacement,human)
set_health_then_bind(replacement)
advance(1)
alive(replacement,0)
advance(2)
alive(replacement,100)
unchanged()
end()
print('PASS re-death before completion invalidates previous notification')
begin()
clock+=12000
apply(replacement,human)
set_health_then_bind(replacement)
advance(3)
assert_life('alive',['alive'])
end()
print('PASS refresh after a 12 second gap in dead HUD/input observations')
