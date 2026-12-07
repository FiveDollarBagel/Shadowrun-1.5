"""Read-only comparison of the running public server's resource-loading setup."""
import argparse, hashlib, json, os, re, struct, tarfile
from pathlib import Path
import preflight

GAME = Path('/opt/shadowrun-dedicated/game')
UPLOADED_TOC = 'af4369da1d78ef9800532a8250ca097178ddbf8018bdbfbd26d1c7067b4e538f'

def require(ok, message):
    if not ok: raise ValueError(message)

def signature_report(exe, toc):
    require(hashlib.sha256(exe).hexdigest() == preflight.EXPECTED_EXE, 'Unexpected reference executable')
    require(172 <= len(toc) <= 4*1024*1024, 'Unexpected TOC size')
    # Exact accepted EXE: PUBLICKEYBLOB at raw offset CF0B50, imported by
    # VA487A98. VA486499 hashes the whole TOC except its final128byte signature.
    blob = exe[0xcf0b50:0xcf0b50+148]
    require(blob[:8] == bytes.fromhex('0602000000240000'), 'Unexpected key header')
    magic,bits,e = struct.unpack_from('<III',blob,8)
    require(magic == 0x31415352 and bits == 1024 and e == 65537, 'Unexpected RSA key')
    modulus = int.from_bytes(blob[20:], 'little')
    decoded = pow(int.from_bytes(toc[-128:], 'little'), e, modulus).to_bytes(128,'big')
    sha = hashlib.sha1(toc[:-128]).digest()
    der = bytes.fromhex('3021300906052b0e03021a05000414')
    prefix = b'\x00\x01' + b'\xff'*(128-3-len(der)-20) + b'\x00' + der
    return {'bytes':len(toc),'sha256':hashlib.sha256(toc).hexdigest(),
            'matches_uploaded_toc':hashlib.sha256(toc).hexdigest()==UPLOADED_TOC,
            'magic':toc[:4].hex(),'pkcs1_sha1_structure_valid':decoded.startswith(prefix),
            'signed_sha1':decoded[-20:].hex() if decoded.startswith(prefix) else None,
            'actual_sha1':sha.hex(),'signature_matches_contents':decoded == prefix+sha}

def selected_env(raw):
    allowed={b'WINEPREFIX',b'WINEARCH',b'WINEDLLOVERRIDES',b'WINEDLLPATH'}
    result={}
    for field in raw.split(b'\0'):
        key,sep,value=field.partition(b'=')
        if sep and key in allowed:result[key.decode()]=value.decode('utf-8','replace')[:2048]
    return result

def mappings(text):
    rows=[]
    for line in text.splitlines():
        fields=line.split(None,5)
        if len(fields)<5:continue
        a,b=fields[0].split('-')
        rows.append({'start':int(a,16),'end':int(b,16),'offset':int(fields[2],16),
                     'path':fields[5].replace('\\040',' ').replace('\\134','\\') if len(fields)==6 else ''})
    return rows

def pe_raw(exe,rva,size):
    nt=struct.unpack_from('<I',exe,0x3c)[0]
    count=struct.unpack_from('<H',exe,nt+6)[0];opt=struct.unpack_from('<H',exe,nt+20)[0]
    for i in range(count):
        off=nt+24+opt+40*i
        vsize,va,rawsize,raw=struct.unpack_from('<4I',exe,off+8)
        if va<=rva and rva+size<=va+rawsize:return exe[raw+rva-va:raw+rva-va+size]
    raise ValueError('RVA outside file-backed section')

def code_comparison(proc, rows, exe):
    bases={r['start'] for r in rows if r['path']==str(GAME/'Shadowrun.exe') and r['offset']==0}
    require(len(bases)==1,'Ambiguous loaded executable base')
    base=bases.pop();result={'image_base':hex(base),'checks':[]}
    # Only fixed code windows without base relocations; no stack/data dump,
    # attach, breakpoint, write, pause or process control.
    with (proc/'mem').open('rb',buffering=0) as mem:
        for rva,size in ((0x8649e,11),(0x87789,6),(0x8643b,6)):
            mem.seek(base+rva);live=mem.read(size);disk=pe_raw(exe,rva,size)
            require(len(live)==size,'Short code read')
            result['checks'].append({'rva':hex(rva),'live':live.hex(),'disk':disk.hex(),'same':live==disk})
        mem.seek(base+0x158aff4);raw=mem.read(4);require(len(raw)==4,'Short import read')
        target=struct.unpack('<I',raw)[0]
        result['CryptVerifySignatureA_import']={'address':hex(target),
            'mapped_paths':sorted({r['path'] for r in rows if r['start']<=target<r['end']})}
    return result

def collect():
    state=preflight.service_state()
    require(state.get('ActiveState')=='active' and state.get('WorkingDirectory')==str(GAME),'Unexpected public service')
    pid=preflight.locate_game(state['ControlGroup']);tick=preflight.ticks(pid);proc=Path('/proc')/str(pid)
    binaries=preflight.mapped_binaries(pid)
    require(binaries['shadowrun.exe']==GAME/'Shadowrun.exe','Unexpected executable path')
    exe=binaries['shadowrun.exe'].read_bytes()
    require(hashlib.sha256(exe).hexdigest()==preflight.EXPECTED_EXE,'Unexpected public executable hash')
    require(binaries['xlive.dll']==GAME/'xlive.dll' and preflight.sha(binaries['xlive.dll'])==preflight.EXPECTED_DLL,'Unexpected public DLL')
    toc_path=GAME/'Resources/game.toc'
    require(toc_path.is_file() and not toc_path.is_symlink() and toc_path.stat().st_size<=4*1024*1024,'Unexpected TOC path/size')
    toc=toc_path.read_bytes();st=toc_path.stat()
    rows=mappings((proc/'maps').read_text())
    result={'version':'RI3d','pid':pid,'start_ticks':tick,'service':state,
            'wine_environment':selected_env((proc/'environ').read_bytes()),
            'toc':signature_report(exe,toc),'toc_mtime_ns':st.st_mtime_ns,
            'loaded_modules':sorted({r['path'] for r in rows if r['path'].lower().endswith(('.dll','.exe','.so'))}),
            'game_root_files':sorted(p.name for p in GAME.iterdir() if p.is_file() and p.suffix.lower() in ('.dll','.exe','.cmd','.bat'))}
    boot=next(int(line.split()[1]) for line in Path('/proc/stat').read_text().splitlines() if line.startswith('btime '))
    result['process_start_unix']=boot+tick/os.sysconf('SC_CLK_TCK')
    result['open_resource_paths']=[]
    for fd in (proc/'fd').iterdir():
        try:path=os.readlink(fd)
        except FileNotFoundError:continue
        if Path(path.removesuffix(' (deleted)')).suffix.lower() in ('.toc','.data','.pws'):
            result['open_resource_paths'].append(path)
    result['open_resource_paths']=sorted(set(result['open_resource_paths']))
    try:result['code']=code_comparison(proc,rows,exe)
    except (OSError,ValueError) as exc:result['code_read_error']=type(exc).__name__
    require(preflight.ticks(pid)==tick,'Public process changed during observation')
    require(preflight.sha(toc_path)==result['toc']['sha256'],'TOC changed during observation')
    result['process_identity_unchanged']=True
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    os.umask(0o077);args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    try:report=collect();ok=True
    except Exception as exc:report={'version':'RI3d','error_type':type(exc).__name__,'error':str(exc) if isinstance(exc,ValueError) else 'Collection unavailable; send this report.'};ok=False
    (args.output/'RI3d-REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
    archive=args.output.with_suffix('.tar.gz')
    with tarfile.open(archive,'x:gz') as tar:tar.add(args.output/'RI3d-REPORT.json',arcname='RI3d-REPORT.json')
    print('Read-only comparison '+('complete.' if ok else 'needs inspection.'))
    print('No game launched, stopped, paused or modified. No configuration changed.')
    print('DONE: '+str(archive));return 0 if ok else 1

if __name__=='__main__':raise SystemExit(main())
