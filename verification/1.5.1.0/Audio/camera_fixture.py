"""Replay client life-state transitions with native executable logic and a synthetic sound bank."""
import struct

import unicorn
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EAX, UC_X86_REG_ECX
from bank_fixture import u, call, get, words, record, states

camera, body, audio, manager = 0x300a000, 0x300b000, 0x300c000, 0x300d000
directory, block, os_imports = 0x300d400, 0x300e000, 0x3010000
body_handle = 0x10002
logger = 0x3011000
write_offset = manager + 0x1c + 0x18
words(camera, 0xf46e44)
words(body + 4, body_handle)
words(body + 12, 7)
words(0x11e8cf0 + (body_handle & 65535) * 8, body, body_handle)
words(0x1279030, audio)
u.mem_write(audio + 13, bytes([1]))
words(0x195ae30, manager)
words(manager + 0x1c + 4, directory, directory + 8, 0, 0, 0, 0)
words(directory, block, 0)
words(0x195a4f0, logger)
words(logger, logger + 0x100)
for offset, address, code in [
    (0, 0x198b27c, "c20400"), (16, 0x198b278, "c20400"),
    (32, 0x198b288, "8b4c2404ff018b01c20400"),
    (48, 0x198b28c, "8b4c2404ff098b01c20400")
]:
    words(address, os_imports + offset)
    u.mem_write(os_imports + offset, bytes.fromhex(code))

def fragment(start, stop, registers):
    u.reg_write(UC_X86_REG_ESP, 0x301d800)
    for reg, value in registers.items():
        u.reg_write(reg, value)
    try:
        u.emu_start(start, stop, count=20000)
    except unicorn.UcError as exc:
        raise RuntimeError(f"Failed at {u.reg_read(UC_X86_REG_EIP):#x}") from exc
    assert u.reg_read(UC_X86_REG_EIP) == stop

read_offset = 0
def drain():
    global read_offset
    commands = []
    while read_offset < get(write_offset):
        address = block + read_offset
        size, opcode, group, state, flags = struct.unpack("<HHIII", u.mem_read(address, 16))
        assert size == 16 and opcode == 3 and group == 877
        fragment(0x9916af, 0x9918c2, {UC_X86_REG_ESI: address})
        assert get(record + 8) == state
        commands.append({880: "dead", 879: "alive"}[state])
        read_offset += size
    return commands

def death():
    call(0x72a1c0, camera, [body, 0])

def handoff():
    fragment(0x7c88bd, 0x7c88cd, {UC_X86_REG_ECX: camera})

def restore_camera():
    fragment(0x7c8e2d, 0x7c8e38, {UC_X86_REG_ESI: camera})

def same_body():
    fragment(0x9493f0, 0x9498e0, {UC_X86_REG_EAX: body, UC_X86_REG_EDI: body})

