#!/usr/bin/env python3
"""Generate relocation-aware preflight fingerprints from the supplied retail EXE."""
from pathlib import Path
import sys, hashlib, pefile
R=Path(__file__).resolve().parent
p=Path(sys.argv[1]);assert hashlib.sha256(p.read_bytes()).hexdigest()=='c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567'
pe=pefile.PE(str(p));im=pe.get_memory_mapped_image()
relocs={e.rva for b in pe.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
addresses=[0x676e10,0x676d0f,0xb809a0,0xb8275b,0xb7b80b,0xb7b7da,0xb85da5,0xb9f533,0xb9e98b,0xb7fcc6,0xb7fd09,0xb9f7cc,0xb9dbae,0xb85ce4,0xb9f884,0xb9f833,0xb9edd4,0xb9e7b4,0xb9f8eb,0xb9f977,0xb8353d,0xb824c4,0xb9b2fa,0xb9cb29,0xbab154,0x485b10,0x485b70,0x49d0f0,0x47c770,0x40155f,0x5653c0,0x55ecc0,0x545ae0,0xbcb780,0x566950,0x639e33,0x639e65,0x65be82,0x648469,0x65080d,0x63c700,0x646ff4]
out=['/* Generated retail preflight; pointers normalized for EXE relocation. */',
     'static const struct {DWORD rva,relocations,size;BYTE bytes[32];} cl_signatures[]={']
for a in addresses:
    r=a-0x400000;n=32
    while any(r+i in relocs for i in range(n-3,n)):n-=1
    mask=sum(1<<i for i in range(n-3) if r+i in relocs)
    out.append('{0x%xUL,0x%xUL,%d,{%s}},'%(r,mask,n,','.join('0x%02x'%x for x in im[r:r+n])))
out.append('};');(R/'chat_local1_signatures.inc').write_text('\n'.join(out)+'\n')
