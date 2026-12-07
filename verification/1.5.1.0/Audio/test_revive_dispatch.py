"""Run the retail respawn selection, result dispatch and local bind gates offline."""
import hashlib
import struct
import sys
from pathlib import Path

import pefile
import unicorn as uc
from unicorn import x86_const as x86


exe = Path(sys.argv[1])
assert hashlib.sha256(exe.read_bytes()).hexdigest() == "c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567"
pe = pefile.PE(str(exe), fast_load=True)
image = pe.get_memory_mapped_image()
vm = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
vm.mem_map(pe.OPTIONAL_HEADER.ImageBase, (len(image) + 4095) & ~4095)
vm.mem_write(pe.OPTIONAL_HEADER.ImageBase, image)
vm.mem_map(0, 0x1000)  # FS exception-chain record
vm.mem_map(0x3000000, 0x20000)
old, new, human, caster, model, manager, sentinel, result_list, ids = range(0x3000000, 0x3009000, 0x1000)
stack = 0x301e000
old_id, new_id, human_id = 0x10002, 0x10003, 0x10004


def word(address, value):
    vm.mem_write(address, struct.pack("<I", value))


def read(address):
    return struct.unpack("<I", vm.mem_read(address, 4))[0]


def byte(address, value):
    vm.mem_write(address, bytes([value]))


def number(address, value):
    vm.mem_write(address, struct.pack("<f", value))


def execute(start, stop, **registers):
    for name, value in registers.items():
        vm.reg_write(getattr(x86, "UC_X86_REG_" + name), value)
    vm.emu_start(start, stop, count=20000)
    assert vm.reg_read(x86.UC_X86_REG_EIP) == stop, hex(vm.reg_read(x86.UC_X86_REG_EIP))


def entity(address, handle):
    word(address + 4, handle)
    slot = 0x11e8cf0 + (handle & 0xffff) * 8
    word(slot, address)
    word(slot + 4, handle)


for address, handle in ((old, old_id), (new, new_id), (human, human_id)):
    entity(address, handle)
word(human, 0xf4b874)
word(0x1279074, manager)
word(caster + 0x8f0, sentinel)
word(sentinel + 4, sentinel)
byte(sentinel + 0x15, 1)

# Execute the real mode-four death test and the subsequent selection.
word(old + 0x78, 4)
byte(model + 0x8d, 1)
number(model + 0xa4, 0)
for hp, bleeding, route in ((0, 0, "respawn"), (0, 1, "respawn"), (100, 1, "bleed"), (100, 0, "skip")):
    number(old + 0x298, hp)
    byte(old + 0x2d8, bleeding)
    byte(old + 0x904, 0)
    execute(0x867a52, 0x867e50 if route == "skip" else 0x867a7b,
            ESI=old, EAX=model, ESP=stack)
    if route != "skip":
        # The omitted middle instructions validate spell range, team, and cast eligibility.
        execute(0x867b2a, 0x867b39 if route == "respawn" else 0x867cff)
    print(f"PASS HP={hp}, bleed={bleeding}: {route}")

# The respawn branch writes the new pawn UID; the bleed-only branch writes the old UID.
execute(0x867c43, 0x867c4b, EDI=new, ESP=stack)
assert read(stack + 0x2c) == new_id & 0xffff
execute(0x867d94, 0x867d9c, ESI=old, ESP=stack)
assert read(stack + 0x30) == old_id & 0xffff
print("PASS distinct result IDs for respawned and bleeding targets")

# The target's reciprocal bindings are written during the inherited addBind
# routine before humanPlayer::addBind evaluates the local camera predicate.
execute(0x77da02, 0x77da2d, ESI=human, EDI=new, ESP=stack)
assert read(new + 0xf90) == human_id and read(human + 0x11c) == new_id
for active, abandoned in ((1, 0), (0, 0), (1, 1)):
    byte(human + 0x104, active)
    byte(human + 0x21a, abandoned)
    next_block = 0x7c8816 if active and not abandoned else 0x7c8b0b
    execute(0x7c87fc, next_block, ESI=human, ESP=stack)
    assert read(new + 0xf90) == human_id and read(human + 0x11c) == new_id
    print(f"PASS fresh bind; active={active}, abandoned={abandoned} -> "
          + ("camera handoff" if next_block == 0x7c8816 else "camera omitted, ownership already written"))

# Decode a native result row and check the target on an ordinary receiving
# peer. A different caster's pawn has an empty investment tree. The optional
# player stats path compares equal team records and falls through. No network,
# Wwise, or hosted server calls are stubbed into this executed slice.
def receive(authority, owner, caster_pawn, expected):
    word(stack + 0x1c, caster_pawn)
    word(stack + 0x20, 0x300a000)
    word(stack + 0x28, model)
    word(new + 0xf90, owner)
    word(result_list, ids)
    word(ids, new_id & 0xffff)
    byte(manager + 0x10d, authority)
    byte(new + 0x2d8, 0)
    execute(0x8680c8, expected, EAX=0, EBP=caster, EDX=result_list, ESP=stack)
    assert vm.reg_read(x86.UC_X86_REG_ESI) == new


receive(0, human_id, caster, 0x8682c3)
receive(1, human_id, caster, 0x8682c3)
receive(0, human_id + 0x10000, caster, 0x8687a8)
receive(0, human_id, new, 0x8687a8)
print("PASS client and authority reach accepted target; stale owner and caster==target are rejected")
