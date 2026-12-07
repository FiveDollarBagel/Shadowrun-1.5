#!/usr/bin/env python3
"""Generate relocation-aware preflight fingerprints from the supplied retail EXE."""
from pathlib import Path
import sys, hashlib, pefile
R=Path(__file__).resolve().parent
p=Path(sys.argv[1]);assert hashlib.sha256(p.read_bytes()).hexdigest()=='c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567'
pe=pefile.PE(str(p));im=pe.get_memory_mapped_image()
relocs={e.rva for b in pe.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
addresses=[0x427b20,0x4281e0,0x428470,0x4285b0,0x423690,0x421910,
           0x4277d0,0xb81a47,0xb81239,0xb83298,0xb7b7b4,0xb8939d,
           0x631550,0x631560,0x658720,0x6586e0,0x63d950,
           0x7166b4,0x7166ea,0x4432ec,0x4ea990,0x714d90,
           0x4e6c77,0x4e7625,0xf486b0,0xf489a0,0xf48c80,0xf3e2d4]
out=['/* Generated retail preflight; pointers normalized for EXE relocation. */',
     'static const struct {DWORD rva,relocations,size;BYTE bytes[32];} mi_signatures[]={']
for a in addresses:
    r=a-0x400000;n=32
    while any(r+i in relocs for i in range(n-3,n)):n-=1
    mask=sum(1<<i for i in range(n-3) if r+i in relocs)
    out.append('{0x%xUL,0x%xUL,%d,{%s}},'%(r,mask,n,','.join('0x%02x'%x for x in im[r:r+n])))
out.append('};');(R/'matchinfo_signatures.inc').write_text('\n'.join(out)+'\n')
