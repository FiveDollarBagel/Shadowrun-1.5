#!/usr/bin/env python3
"""Generate CI14's optional, relocation-aware map-read preflight."""
from pathlib import Path
import sys,hashlib,pefile
root=Path(__file__).resolve().parent
path=Path(sys.argv[1])
assert hashlib.sha256(path.read_bytes()).hexdigest()=='c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567'
pe=pefile.PE(str(path));im=pe.get_memory_mapped_image()
relocs={e.rva for b in pe.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
regions=[(0x680cd0,7),(0x714dac,19),(0x714dcb,22),(0x714de9,23),
         (0x714e08,0x43),(0x714fa0,0x27),(0x4e6f10,4),
         (0x4e7bbd,0x43),(0x4e7c00,0x80),(0x4e7d15,0x49),
         (0x466df0,0x26),(0x46a2d0,0x28),(0x46a300,0x26),
         (0x4e7140,0x5c),(0x4ea990,8),(0xf1fdc0,4),
         (0xf486b4+0x104,8),(0xf489a4+0x104,8),(0xf48c84+0x104,8),
         (0xf21a50,8),(0x102bfec,20),(0x10f26c8,32)]
out=['/* Generated from retail; optional map display fails closed on mismatch. */',
     'static const struct {DWORD rva,relocations,size;BYTE bytes[32];} mi_map_sig[]={']
for a,total in regions:
 r=a-0x400000;end=r+total
 while r<end:
  n=min(32,end-r)
  while any(r+i in relocs for i in range(max(0,n-3),n)):n-=1
  assert n>0
  mask=sum(1<<i for i in range(max(0,n-3)) if r+i in relocs)
  out.append('{0x%xUL,0x%xUL,%d,{%s}},'%(r,mask,n,','.join('0x%02x'%x for x in im[r:r+n])))
  r+=n
out.append('};');(root/'matchinfo_map_signatures.inc').write_text('\n'.join(out)+'\n')
print('Generated',len(out)-3,'map fingerprints')
