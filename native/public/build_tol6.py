"""Build the public TOL6 x86 DLL/probe and derive exact verification RVAs from COFF symbols.

Usage: PYTHONPATH=native_test_deps python3 Source/build_tol6.py /path/to/zig
No live game/server is started. pefile is a build-time dependency only.
"""
from pathlib import Path
import hashlib,json,re,struct,subprocess,sys
import pefile

root=Path(__file__).resolve().parent.parent
source=root/'Source';build=root/'build';build.mkdir(exist_ok=True)
zig=str(Path(sys.argv[1]).resolve())
with (build/'build.log').open('w') as log:
 for name,src in [('runtime','runtime.c'),('xlive','xlive_generated.c'),('probe','dsr1_test_probe.c')]:
  cmd=[zig,'cc','-target','x86-windows-msvc','-Os','-fno-stack-protector','-fno-builtin','-ffunction-sections','-fms-extensions','-fasm-blocks','-I',str(source),'-c',str(source/src),'-o',str(build/(name+'.obj'))]
  print(cmd,file=log,flush=True);subprocess.run(cmd,check=True,stdout=log,stderr=subprocess.STDOUT)
 for name in ('xlive','probe'):
  cmd=[zig,'build-lib','-dynamic','-target','x86-windows-msvc','-fentry=DllMain@12','-fno-compiler-rt','-fno-ubsan-rt',str(build/(name+'.obj')),str(build/'runtime.obj'),str(source/'xlive_native_094.def'),'-femit-bin='+str(build/(name+'.dll'))]
  print(cmd,file=log,flush=True);subprocess.run(cmd,check=True,stdout=log,stderr=subprocess.STDOUT)

obj=(build/'xlive.obj').read_bytes()
_,section_count,_,symbol_pointer,symbol_count,optional_size,_=struct.unpack_from('<HHIIIHH',obj)
sections=[struct.unpack_from('<8sIIIIIIHHI',obj,20+optional_size+i*40) for i in range(section_count)]
strings=obj[symbol_pointer+symbol_count*18:]
symbols={};symbol_indices={};i=0
while i<symbol_count:
 record=obj[symbol_pointer+i*18:symbol_pointer+(i+1)*18]
 raw_name=record[:8]
 if raw_name[:4]==b'\0'*4:raw_name=strings[struct.unpack_from('<I',raw_name,4)[0]:].split(b'\0',1)[0]
 else:raw_name=raw_name.split(b'\0',1)[0]
 value,section,kind,storage,aux=struct.unpack_from('<IhHBB',record,8)
 symbols[raw_name.decode(errors='replace')]=(value,section)
 symbol_indices[raw_name.decode(errors='replace')]=i
 i+=aux+1
pe=pefile.PE(str(build/'xlive.dll'));image=pe.get_memory_mapped_image()
def locate_function(name):
 value,index=symbols['_'+name];section=sections[index-1]
 assert value==0,'Expected a function-per-section COFF image'
 raw_size,raw_pointer,reloc_pointer,reloc_count=section[3],section[4],section[5],section[7]
 code=obj[raw_pointer:raw_pointer+raw_size];mask=bytearray(b'\xff'*len(code))
 for j in range(reloc_count):
  offset,_,kind=struct.unpack_from('<IIH',obj,reloc_pointer+j*10)
  assert kind in (6,20),('Unexpected x86 COFF relocation',kind)
  mask[offset:offset+4]=b'\0'*4
 fixed=[(m.start(),m.end()) for m in re.finditer(b'\xff+',mask)]
 start,end=max(fixed,key=lambda x:x[1]-x[0]);assert end-start>=5
 needle=code[start:end];matches=[];position=0
 while True:
  found=image.find(needle,position)
  if found<0:break
  position=found+1;rva=found-start
  if rva>=0 and rva+len(code)<=len(image) and all(not mask[k] or image[rva+k]==v for k,v in enumerate(code)):
   matches.append(rva)
 assert len(matches)==1,(name,matches)
 return {'name':name,'rva':matches[0],'hex':image[matches[0]:matches[0]+len(code)].hex()}

regions=[locate_function(n) for n in ('pm2_pump_wrap','pm2_collect','pm2_native_snapshot','pm2_queues_empty','pm2_pending')]
fields=['magic','version','size','enabled','attempted','base','pump_calls','sweeps','reclaimed','protected_routes','layout_skips','busy_skips','queue_skips','allocation_failures','outbound_missing','resolve_missing','neutralized_skips','last_sweep_tick','last_reclaimed_vip','active_maps','scope_failures']
header=struct.pack('<III',0x324d5053,2,len(fields)*4)
positions=[m.start() for m in re.finditer(re.escape(header),image)]
assert len(positions)==1,positions
manifest={
 'schema':'shadowrun.pm2.candidate.v1',
 'baseline_sha256':'88ae24481c03829221664f12ae2ddcc786ee3752705b2072d2c813aaf1e2085c',
 'candidate_sha256':hashlib.sha256((build/'xlive.dll').read_bytes()).hexdigest(),
 'runtime_regions':regions,
 'diagnostic':{'rva':positions[0],'size':len(fields)*4,'fields':{n:i*4 for i,n in enumerate(fields)},
  'required_values':{'magic':0x324d5053,'version':2,'size':len(fields)*4,'enabled':1,'attempted':1,'scope_failures':0},'advancing_counter':'pump_calls'},
 'game_hooks':[{'name':'transport_tail','rva':0x232777,'kind':'relative_jump','target_dll_rva':regions[0]['rva']}],
 'scope':'Public dedicated direct orphan routes only. Existing relay admission/mesh ownership remains pinned.'
}
manifest['tree_hooks']={n:locate_function(n)['rva'] for n in ('tol2_wrap','tol2_remove_wrap')}
def referenced_flag(function, symbol):
 region = locate_function(function)
 _, section_index = symbols['_'+function]
 section = sections[section_index-1]
 offsets = [offset for offset, target, kind in
            (struct.unpack_from('<IIH',obj,section[5]+10*j) for j in range(section[7]))
            if target == symbol_indices[symbol] and kind == 6]
 assert len(offsets)==1,(function,offsets)
 return struct.unpack_from('<I',image,region['rva']+offsets[0])[0]-pe.OPTIONAL_HEADER.ImageBase

flag = referenced_flag('tol2_removed','_g_tol2_enabled')
assert flag == referenced_flag('tol2_gate','_g_tol2_enabled') and 0 < flag < pe.OPTIONAL_HEADER.SizeOfImage
manifest['tree_enabled_rva'] = flag
manifest['previous_sha256']='136285536974861dcd4add0b2c37de153cbbe46c3e743c7385223b3543671da4'
manifest['scope']='Public dedicated Tree of Life slope settling on the TOL4 baseline'
smoke=locate_function('essence_smoke_room')
manifest['smoke']=smoke
manifest['runtime_regions'].append(smoke)
manifest['game_hooks'].append(dict(name='dwarf_smoke',rva=0x47dafd,kind='relative_jump',target_dll_rva=smoke['rva']))
(build/'candidate.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(json.dumps({'candidate_sha256':manifest['candidate_sha256'],'diagnostic_rva':positions[0],'bridge_rva':regions[0]['rva'],'runtime_region_count':len(regions)},indent=2))
