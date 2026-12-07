"""Emulate the game, audio bank actions and compiled x86 client.

Arguments: Shadowrun.exe probe.dll candidate.dll published.dll core.data
           [--shipping --symbols path.json] [--baseline]
--baseline reproduces the late bank action in the published 1.5.0.08 DLL.
"""
import sys
import struct
import hashlib
import json
import re
from pathlib import Path
import unicorn
import pefile
from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ECX
import camera_fixture as f
from bank_fixture import u, get, words, call, record

gb = 0x400000
db = 0x18000000
is_shipping = '--shipping' in sys.argv
probe = None if is_shipping else pefile.PE(sys.argv[2])
shipping, original = [pefile.PE(path) for path in sys.argv[3:5]]
exports = lambda pe: {(s.ordinal, s.name) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
assert exports(shipping) == exports(original) and len(exports(shipping)) == 223
assert not hasattr(shipping,'DIRECTORY_ENTRY_IMPORT') and shipping.OPTIONAL_HEADER.DllCharacteristics & 0x140 == 0x140
target = shipping if is_shipping else probe
target.relocate_image(db)
u.mem_map(db, (target.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095)
u.mem_write(db,target.get_memory_mapped_image())
if is_shipping:
    symbols=json.loads(Path(sys.argv[sys.argv.index('--symbols')+1]).read_text())
    assert symbols['sha256']==hashlib.sha256(Path(sys.argv[3]).read_bytes()).hexdigest()
    mapping={k:v+db for k,v in symbols['rvas'].items()}
    slots='ga1_install ga1_observe g_kbm1_base g_kbm2_installed pGetCurrentThreadId pGetTickCount pVirtualProtect g_guide72_flush pVirtualQuery ga1_pending ga1_state ga1_enter ga1_leave ga1_try_enter'.split()
    addresses=[mapping[k] for k in slots]
else:
    entry = db+next(s.address for s in probe.DIRECTORY_ENTRY_EXPORT.symbols if s.name == b'ga1_probe')
    addresses=[call(entry,0,[i]) for i in range(14)]
install, observe, base_p, installed_p, thread_p, clock_p, protect_p, flush_p, query_p, pending_p, setter, enter_p, leave_p, try_p = addresses
scratch = 0x4000000
u.mem_map(scratch,0x20000)
clock=10000
thread=9
fail_protect=False

def api(address,argc,func):
    def hook(emu,at,size,data):
        sp=emu.reg_read(UC_X86_REG_ESP)
        args=[get(sp+4+i*4) for i in range(argc)]
        result=func(*args)
        emu.reg_write(UC_X86_REG_EAX,result)
        emu.reg_write(UC_X86_REG_EIP,get(sp))
        emu.reg_write(UC_X86_REG_ESP,sp+4+4*argc)
    return u.hook_add(unicorn.UC_HOOK_CODE,hook,begin=address,end=address)

def query(address,out,size):
    for lo,hi,_ in u.mem_regions():
        if lo<=address<=hi:
            words(out,lo,lo,0x40,hi-lo+1,0x1000,0x40,0x20000)
            return 28
    return 0

def protect(address,size,mode,out):
    if fail_protect:return 0
    words(out,0x20)
    return 1

locked=False
def enter(lock):
    global locked
    assert not locked
    locked=True
    return 1
def leave(lock):
    global locked
    assert locked
    locked=False
    return 1
def try_enter(lock):
    return 0 if locked else enter(lock)
for i,(slot,argc,func) in enumerate([(thread_p,0,lambda:thread),(clock_p,0,lambda:clock),
             (protect_p,4,protect),(flush_p,3,lambda *args:1),(query_p,3,query),(enter_p,1,enter),(leave_p,1,leave),(try_p,1,try_enter)]):
    addr=scratch+0x100+i*0x10
    words(slot,addr)
    api(addr,argc,func)
if is_shipping:
    # Real PE module walk, with a single kernel32 image in a miniature loader list.
    u.mem_map(0,4096)
    peb,ldr,module,name=scratch+0x8000,scratch+0x8100,scratch+0x8200,scratch+0x8300
    words(0x30,peb)
    words(peb+12,ldr)
    words(ldr+0x14,module+8)
    words(module+8,ldr+0x14)
    words(module+0x18,scratch+0x9000)
    wide='kernel32.dll'.encode('utf-16le')
    words(module+0x2c,len(wide)|((len(wide)+2)<<16),name)
    u.mem_write(name,wide+bytes(2))
    apis={b'AcquireSRWLockExclusive':get(enter_p),b'ReleaseSRWLockExclusive':get(leave_p),b'TryAcquireSRWLockExclusive':get(try_p)}
    def get_proc(module_address,ptr):
        assert module_address==scratch+0x9000
        return apis[bytes(u.mem_read(ptr,32)).split(bytes(1))[0]]
    api(scratch+0x300,2,get_proc)
    words(mapping['pGetProcAddress'],scratch+0x300)
    for addr in (enter_p,leave_p,try_p): words(addr,0)
words(base_p,gb)
words(installed_p,1)
site=0x4da270
orig=bytes(u.mem_read(site,5))
bank_site=0x9c2b04
bank_original=bytes(u.mem_read(bank_site,5))
assert bank_site+5+struct.unpack_from('<i',bank_original,1)[0]==0x99dea0
u.mem_write(site,b'\x90'+orig[1:])
call(install,0,[])
assert bytes(u.mem_read(site,5))==b'\x90'+orig[1:]
assert bytes(u.mem_read(bank_site,5))==bank_original
u.mem_write(site,orig)
if '--baseline' not in sys.argv:
    # A different action prologue must prevent only the optional bank hook.
    module_snapshot=bytes(u.mem_read(db,target.OPTIONAL_HEADER.SizeOfImage))
    bank_entry=0x9c2af0
    first=bytes(u.mem_read(bank_entry,1))
    u.mem_write(bank_entry,b'\x90')
    call(install,0,[])
    assert bytes(u.mem_read(bank_site,5))==bank_original
    camera_jump=bytes(u.mem_read(site,5))
    assert camera_jump[0]==0xe8 and site+5+struct.unpack_from('<i',camera_jump,1)[0]==setter
    u.mem_write(bank_entry,first)
    u.mem_write(site,orig)
    u.mem_write(db,module_snapshot)
    print('PASS mismatched authored-action signature leaves it intact and retains camera recovery')
call(install,0,[])
site_code=bytes(u.mem_read(site,5))
assert site_code[0]==0xe8 and site+5+struct.unpack_from('<i',site_code,1)[0]==setter
call(install,0,[])
assert bytes(u.mem_read(site,5))==site_code
bank_call=bytes(u.mem_read(bank_site,5))
assert (bank_call==bank_original)==('--baseline' in sys.argv)

human=scratch+0x1000
model=scratch+0x3000
view=scratch+0x4000
app=scratch+0x5000
def register(obj,slot):
    handle=0x10000+slot
    words(obj+4,handle)
    words(0x11e8cf0+slot*8,obj,handle)
    return handle
human_id=register(human,4)
view_id=register(view,5)
cam_id=register(f.camera,6)
model_id=register(model,7)
words(human,0xf4b874)
words(human+0x100,0)
u.mem_write(human+0x104,b'\1')
words(human+0x11c,f.body_handle)
words(human+0x690,view_id)
u.mem_write(view+0x14,b'\1')
words(view+0x460,human_id)
words(f.body+0xf90,human_id)
words(f.body+0x1c,model_id)
u.mem_write(model+0x8d,b'\1')
words(model+0xa4,0)
words(0x1277b7c,app)
words(app+0x40,cam_id)
# 8dc580 decodes the health from these fields if +288 == 0.
words(f.body+0x284,0)
words(f.body+0x298,0x42c80000)
if is_shipping:
    section=next(sec for sec in shipping.sections if sec.Name.startswith(b'.text'))
    code=bytes(u.mem_read(db+section.VirtualAddress,section.Misc_VirtualSize))
    callsites=[]
    for m in re.finditer(b'\xe8',code):
        i=m.start()
        if i+5>len(code):continue
        addr=db+section.VirtualAddress+i
        if addr+5+struct.unpack_from('<i',code,i+1)[0]==observe:callsites.append(addr)
    assert len(callsites)==2,callsites

def ticks(n,who=human):
    global clock
    for _ in range(n):
        clock+=250
        if is_shipping:
            # Both private call sites pass the human in ECX in the optimized release object.
            a=callsites[(clock//250)%2]
            f.fragment(a,a+5,{UC_X86_REG_ECX:who})
        else:
            call(observe,0,[who])
def assert_life(state,commands):
    got=f.drain()
    assert got==commands,(got,commands)
    assert get(record+8)=={'dead':880,'alive':879}[state]
def death():
    f.death()
    assert_life('dead',['dead'])
    assert get(pending_p)==1
def assert_recovered():
    assert_life('alive',['alive'])
    assert get(pending_p)==0
    ticks(12)
    assert_life('alive',[])

from bank_actions import extract
from bank_fixture import states
cast_action, stop_action = extract(sys.argv[5])
def smoke_action(action, transition=0):
    # Run the retail state action on the same state manager as camera command dispatch.
    obj=scratch+0x19000
    words(obj+0x24,*action,transition)
    assert call(0x9c2af0,obj,[0]) == 1

baseline='--baseline' in sys.argv
def check_late_action():
    # Both supported input paths are called after earlier successful queue submission.
    # Retail's authored audio action then arrives several seconds later.
    assert get(pending_p)==0
    smoke_action(cast_action)
    assert_life('dead',[])
    ticks(24)
    if baseline:
        assert_life('dead',[])
    else:
        assert_life('alive',['alive'])
    assert get(pending_p)==0
    ticks(8)
    assert_life('dead' if baseline else 'alive',[])

death()
f.handoff()
assert_life('alive',['alive'])
ticks(2)
assert_recovered()
check_late_action()
print(('REPRODUCED stale death mix' if baseline else 'PASS recovery')+
      ' after completed native handoff, successful earlier correction and delayed authored dead action')

death()
f.restore_camera()
new_body=scratch+0x11000
u.mem_write(new_body,bytes(u.mem_read(f.body,0xfa0)))
words(human+0x11c,register(new_body,12))
ticks(2)
assert_recovered()
check_late_action()
print(('REPRODUCED stale death mix' if baseline else 'PASS recovery')+
      ' after round reset, new pawn and delayed authored dead action')
words(human+0x11c,f.body_handle)

# The native death camera can acquire the right body while audio is disabled.
# In that order there is no camera audio callback to arm the old correction.
smoke_action(stop_action)
assert_life('alive',[])
u.mem_write(f.audio+13,b'\x00')
f.death()
words(f.body+0x298,0)
assert get(f.camera+0x45c)==f.body_handle and get(f.camera+0x468)==0x3f800000
ticks(4)
assert_life('alive',[])
assert get(pending_p)==0
smoke_action(cast_action)
ticks(3)
assert_life('dead',[])
u.mem_write(f.audio+13,b'\x01')
f.restore_camera()
words(f.body+0x298,0x42c80000)
f.same_body()
ticks(24)
if baseline:
    assert_life('dead',[])
else:
    assert_life('alive',['alive'])
ticks(8)
assert_life('dead' if baseline else 'alive',[])
print(('REPRODUCED stale death mix' if baseline else 'PASS recovery')+
      ' after camera audio was disabled at death and the same pawn was revived')
if baseline:
    sys.exit(0)

death()
f.handoff()
assert_life('alive',['alive'])
smoke_action(cast_action)
assert_life('dead',[])
ticks(2)
assert_recovered()
print('PASS early authored dead action during native handoff')

# An unrelated group can use the same numeric state as life. The hook must
# preserve the action's original state manager, group, value and transition.
from bank_fixture import pair2
other_record = scratch+0x1a000
words(pair2,87,other_record)
forwarded=[]
def observe_state_args(emu,address,size,data):
    stack = emu.reg_read(UC_X86_REG_ESP)
    forwarded.append((emu.reg_read(UC_X86_REG_ECX), get(stack+4), get(stack+8), get(stack+12)))
native_args = u.hook_add(unicorn.UC_HOOK_CODE,observe_state_args,begin=0x99dea0,end=0x99dea0)
smoke_action((87,cast_action[1]),1)
u.hook_del(native_args)
assert forwarded==[(states,87,cast_action[1],1)] and get(other_record+8)==cast_action[1]
ticks(4)
assert_life('alive',[])
print('PASS unrelated group with identical state ID forwarded unchanged and ignored for recovery')

# Stop the game thread at the real setter's successful return, immediately
# after queueing alive. Schedule an audio worker that consumes it, then applies
# dead. Resume the game thread's cleanup and verify the newer marker survives.
from unittest.mock import patch
smoke_action(cast_action)
ticks(1)
assert_life('dead',[])
interleaved=[]
real_start = u.emu_start
def pause_at_submit(emu,address,size,data):
    assert emu.reg_read(UC_X86_REG_EAX)==1 and locked
    emu.emu_stop()
def schedule_audio_worker(begin,until,**limits):
    real_start(begin,until,**limits)
    interrupted=u.reg_read(UC_X86_REG_EIP)
    assert interrupted==0x98d743
    u.hook_del(pause)
    saved=u.context_save()
    stack_page=0x301c000
    stack_contents=bytes(u.mem_read(stack_page,0x3000))
    with patch.object(u,'emu_start',real_start):
        assert_life('alive',['alive'])
        smoke_action(cast_action)
        assert_life('dead',[])
    u.mem_write(stack_page,stack_contents)
    u.context_restore(saved)
    interleaved.append(True)
    real_start(interrupted,until,**limits)
pause=u.hook_add(unicorn.UC_HOOK_CODE,pause_at_submit,begin=0x98d743,end=0x98d743)
with patch.object(u,'emu_start',schedule_audio_worker):
    ticks(1)
assert interleaved==[True]
assert_life('dead',[])
ticks(2)
assert_recovered()
print('PASS newer authored dead delivered during successful correction survives game-thread cleanup')

# A genuine cast on an ordinary living player must keep its normal mix.
smoke_action(cast_action)
call(0x7d0d30,f.body,[0x3f800000])
ticks(8)
assert_life('dead',[])
smoke_action(stop_action)
call(0x7d0d30,f.body,[0])
ticks(2)
assert_life('alive',[])
death()
f.handoff()
assert_life('alive',['alive'])
smoke_action(cast_action)
call(0x7d0d30,f.body,[0x3f800000])
ticks(8)
assert_life('dead',[])
call(0x7d0d30,f.body,[0x3d000000])
ticks(3)
assert_life('dead',[])
call(0x7d0d30,f.body,[0])
ticks(2)
assert_recovered()
print('PASS normal Smoke, active Smoke after handoff and partial fade, no correction until Smoke clears')

death()
ticks(4)
assert_life('dead',[])
f.handoff()
assert_life('alive',['alive'])
ticks(2)
assert_recovered()
print('PASS ordinary death, active death camera, native alive handoff, no repeated writes')
death()
f.restore_camera()
f.same_body()
assert_life('dead',[])
ticks(1)
assert_life('dead',[])
ticks(1)
assert_recovered()
print('PASS actual load reset and duplicate body message, automatic recovery without purchase')

# A new round can replace the body without replacing the local human.
death()
f.restore_camera()
ticks(1)
next_body=scratch+0x11000
u.mem_write(next_body,bytes(u.mem_read(f.body,0xfa0)))
next_id=register(next_body,12)
words(human+0x11c,next_id)
ticks(1)
assert_life('dead',[])
ticks(1)
assert_recovered()
words(human+0x11c,f.body_handle)
print('PASS new-round replacement body starts a fresh living observation')

death()
f.restore_camera()
ticks(1)
f.death()
assert_life('dead',['dead'])
ticks(5)
assert_life('dead',[])
f.restore_camera()
u.mem_write(f.audio+13,bytes(1))
ticks(4)
assert_life('dead',[])
u.mem_write(f.audio+13,bytes([1]))
ticks(1)
assert_recovered()
print('PASS second death cancels pending correction and a disabled audio manager defers it')

for name,addr,fmt,invalid in [
    ('spectator',human+0x220,'B',1),('remote player',human+0x104,'B',0),
    ('inactive local player',human+0x21a,'B',1),('different owner',f.body+0xf90,'I',123),
    ('stale pawn',human+0x11c,'I',0x20002),('still dead',f.body+0x298,'I',0),
    ('inactive HUD',view+0x14,'B',0),('other camera active',app+0x44,'I',0x10008),
    ('unknown model',f.body+0x1c,'I',0),('secondary player',human+0x100,'I',1)]:
    other=scratch+0x6000
    register(other,8)
    words(other,0xf46e44)
    words(other+0x45c,123)
    size=struct.calcsize('<'+fmt)
    prior=bytes(u.mem_read(addr,size))
    death()
    f.restore_camera()
    u.mem_write(addr,struct.pack('<'+fmt,invalid))
    ticks(4)
    assert_life('dead',[])
    u.mem_write(addr,prior)
    ticks(2)
    assert_recovered()
    print('PASS',name)

# A second listener can legitimately own the shared Smoke mix. The roster
# lookup is a fixture. Ownership, cameras, Smoke fade and submissions run in the DLL.
other_human=scratch+0xd000
other_body=scratch+0x14000
other_profile=scratch+0x16000
other_players=scratch+0x17000
other_camera=scratch+0x6000
other_cam_id=register(other_camera,8)
words(other_camera+0x45c,0)
other_human_id=register(other_human,14)
other_body_id=register(other_body,15)
words(other_human,0xf4b874)
words(other_human+0x100,1)
u.mem_write(other_human+0x104,b'\1')
words(other_human+0x11c,other_body_id)
words(other_body+0xf90,other_human_id)
words(app+0x44,other_cam_id)
words(gb+0x113cdc0+4,other_profile)
words(gb+0xe79074,other_players)
def roster(profile):
    assert profile==other_profile+8 and u.reg_read(UC_X86_REG_ECX)==other_players
    return other_human
lookup=api(gb+0xec4e0,1,roster)
death()
f.restore_camera()
call(0x7d0d30,other_body,[0x3f800000])
ticks(5)
assert_life('dead',[])
call(0x7d0d30,other_body,[0])
ticks(2)
assert_recovered()
u.hook_del(lookup)
words(app+0x44,0)
print('PASS secondary local listener in Smoke defers the shared reset')

# Retain one confirmation after a native handoff, even when the queue drains later.
death()
f.handoff()
ticks(8)
assert_life('alive',['alive','alive'])
assert get(pending_p)==0
ticks(8)
assert_life('alive',[])

# Force a full queue whose next allocation fails. First let the normal alive write fail.
death()
read=f.read_offset
words(f.write_offset,2048)
failures=[]
def refuse_block(emu,address,size,data):
    sp=emu.reg_read(UC_X86_REG_ESP)
    assert get(sp+8)==2048
    failures.append(1)
    emu.reg_write(UC_X86_REG_EAX,0)
    emu.reg_write(UC_X86_REG_EIP,get(sp))
    emu.reg_write(UC_X86_REG_ESP,sp+4)
fault=u.hook_add(unicorn.UC_HOOK_CODE,refuse_block,begin=0x9d9090,end=0x9d9090)
f.handoff()
ticks(2)
assert len(failures)==2
u.hook_del(fault)
words(f.write_offset,read)
ticks(1)
assert_recovered()
print('PASS rejected native alive followed by rejected corrective write and successful retry')

death()
read=f.read_offset
words(f.write_offset,2048)
fault=u.hook_add(unicorn.UC_HOOK_CODE,refuse_block,begin=0x9d9090,end=0x9d9090)
failures.clear()
f.handoff()
ticks(8)
assert len(failures)==4
ticks(9)
assert len(failures)==4
u.hook_del(fault)
words(f.write_offset,read)
ticks(10)
assert_recovered()
print('PASS audio rejection beyond three attempts, rate-limited recovery without a second handoff')

# A bank-only correction must also survive a full queue. An authored alive
# arriving while it is waiting should satisfy that obligation immediately.
for native_stop in (False,True):
    smoke_action(cast_action)
    assert_life('dead',[])
    old_read=f.read_offset
    words(f.write_offset,2048)
    failures.clear()
    fault=u.hook_add(unicorn.UC_HOOK_CODE,refuse_block,begin=0x9d9090,end=0x9d9090)
    ticks(2)
    assert len(failures)==1 and get(pending_p)==0
    u.hook_del(fault)
    words(f.write_offset,old_read)
    if native_stop:
        smoke_action(stop_action)
        ticks(6)
        assert_life('alive',[])
    else:
        ticks(1)
        assert_recovered()
print('PASS late-action retry after a full queue, and ordinary Smoke stop cancels a pending retry')

death()
f.restore_camera()
locked=True
ticks(4)
assert_life('dead',[])
locked=False
thread=10
ticks(3)
assert_recovered()
assert not locked
print('PASS busy callback defers, subsequent callback recovers with serialized state updates')
print('PASS x86 client, release export compatibility, signature refusal and idempotent installation')
