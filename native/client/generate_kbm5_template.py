#!/usr/bin/env python3
"""Regenerate native renderer bytes from the supported user-owned Shadowrun.exe.
Requires pefile/capstone. Usage: generate_kbm5_template.py path/to/Shadowrun.exe
"""
import hashlib,sys
from pathlib import Path
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
path=Path(sys.argv[1])
assert hashlib.sha256(path.read_bytes()).hexdigest()=='c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567','Unsupported executable'
p=pefile.PE(str(path));base=0x400000;start,end=0x913d60,0x91496c
code=p.get_memory_mapped_image()[start-base:end-base]
absfix=[e.rva-(start-base) for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3 and start-base<=e.rva<end-base]
rel=[]
for x in Cs(CS_ARCH_X86,CS_MODE_32).disasm(code[:0x91494c-start],start):
 if x.bytes[0]==0xe8 and len(x.bytes)==5:rel.append((x.address-start+1,int(x.op_str,16)-base))
 elif x.mnemonic.startswith('j') and x.op_str.startswith('0x'):assert start<=int(x.op_str,16)<end
lines=['/* Exact retail HUDControl::Render; generated from supplied PE, not a new renderer. */',f'#define KBM5_NATIVE_RVA 0x{start-base:x}',f'#define KBM5_NATIVE_SIZE 0x{len(code):x}','static const BYTE kbm5_native_bytes[]={']
lines += [','.join('0x%02x'%b for b in code[i:i+16])+',' for i in range(0,len(code),16)]
lines+=['};','static const DWORD kbm5_absfix[]={'+','.join(hex(o) for o in absfix)+'};','static const struct {DWORD offset,target;} kbm5_relfix[]={'+','.join('{0x%x,0x%x}'%v for v in rel)+'};']
out=Path(__file__).with_name('kbm5_native_template.inc');out.write_text('\n'.join(lines)+'\n')
print(f'{len(code)} bytes, {len(absfix)} absolute fixups, {len(rel)} relative call fixups: {out}')
