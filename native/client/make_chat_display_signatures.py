#!/usr/bin/env python3
"""Generate relocation-aware preflight fingerprints from the supplied retail EXE."""
from pathlib import Path
import sys, hashlib, pefile
R=Path(__file__).resolve().parent
p=Path(sys.argv[1]);assert hashlib.sha256(p.read_bytes()).hexdigest()=='c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567'
pe=pefile.PE(str(p));im=pe.get_memory_mapped_image()
relocs={e.rva for b in pe.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
addresses=[0x70c730,7415728, 6773168, 6778127, 12041471, 12016550, 12041528, 12062743, 12015251, 12025073, 12082255, 12083733, 12063289, 12071576, 12065351, 12216227, 12215730, 12215765, 12215855, 12208209, 12214011, 12207904, 12204407, 12037625, 4230224, 4230128, 4230160, 12065391, 12082516, 12082488, 12082460, 12059409, 12009081]
out=['/* Generated retail preflight; pointers normalized for EXE relocation. */',
     'static const struct {DWORD rva,relocations,size;BYTE bytes[32];} cd_signatures[]={']
for a in addresses:
    r=a-0x400000;n=32
    while any(r+i in relocs for i in range(n-3,n)):n-=1
    mask=sum(1<<i for i in range(n-3) if r+i in relocs)
    out.append('{0x%xUL,0x%xUL,%d,{%s}},'%(r,mask,n,','.join('0x%02x'%x for x in im[r:r+n])))
out.append('};');(R/'chat_display_signatures.inc').write_text('\n'.join(out)+'\n')
