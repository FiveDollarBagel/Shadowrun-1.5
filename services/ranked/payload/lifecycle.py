"""RI3: bounded start/stop helpers for a dedicated copy on distinct host ports.

Only creates an exact RI3 run directory and its uniquely named transient unit.
Never stops the public service, initializes its Wine prefix or changes firewall rules.
"""
import argparse
import configparser
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import preflight
import match_assignment

BASE=Path('/opt/shadowrun-ri3-test')
PUBLIC_GAME=Path('/opt/shadowrun-dedicated/game')
PUBLIC_PREFIX=Path('/home/shadowrun/.wine-shadowrun')
PROFILE=Path('drive_c/users/shadowrun/AppData/Roaming/Microsoft/Shadowrun')
GiB=1024**3
CGROUPS=Path('/sys/fs/cgroup')


def require(ok,message):
    if not ok:raise RuntimeError(message)


def command(args,timeout=25,check=True):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout)
    if check and p.returncode:raise RuntimeError('Command failed: '+Path(args[0]).name)
    return p


def unit_name(run_id):
    require(re.fullmatch('[0-9a-f]{32}',run_id) is not None,'Invalid run ID')
    return 'shadowrun-ri3-'+run_id+'.service'


def state(unit):
    require(unit==preflight.SERVICE or re.fullmatch(r'shadowrun-ri3-[0-9a-f]{32}\.service',unit),'Unexpected unit')
    fields=('LoadState','ActiveState','SubState','MainPID','ControlGroup','Result','MemoryCurrent','MemoryPeak','CPUUsageNSec','PrivateNetwork','PrivateTmp','ProtectSystem','KillMode','RuntimeMaxUSec','AmbientCapabilities','CapabilityBoundingSet')
    p=command(['systemctl','show',unit]+['--property='+x for x in fields],check=False)
    result={}
    for line in p.stdout.splitlines():
        k,sep,v=line.partition('=')
        if sep and k in fields:result[k]=v
    require(result.get('LoadState') is not None,'Could not determine unit state')
    return result


def unit_members(unit):
    require(re.fullmatch(r'shadowrun-ri3-[0-9a-f]{32}\.service',unit),'Unexpected test unit')
    st=state(unit)
    group=st.get('ControlGroup') or '/system.slice/'+unit
    require(group=='/system.slice/'+unit,'Unexpected test cgroup')
    # --collect can unload the unit before every kernel task has disappeared.
    # Always check its exact known cgroup path, even with LoadState=not-found.
    base=CGROUPS/group.lstrip('/')
    ids=set()
    for p in [base/'cgroup.procs']+list(base.glob('**/cgroup.procs')):
        try:ids.update(int(v) for v in p.read_text().split())
        except FileNotFoundError:pass
    return sorted(ids)


def stop_test(unit):
    require(re.fullmatch(r'shadowrun-ri3-[0-9a-f]{32}\.service',unit),'Refusing stop outside RI3')
    known={}
    for pid in unit_members(unit):
        try:known[pid]=preflight.ticks(pid)
        except FileNotFoundError:pass
    command(['systemctl','stop',unit],check=False,timeout=45)
    st=state(unit)
    require(st.get('LoadState')=='not-found' or st.get('ActiveState') in ('inactive','failed'),'Test unit did not stop')
    until=time.monotonic()+5
    while True:
        remaining=unit_members(unit)
        for pid,tick in known.items():
            try:
                if preflight.ticks(pid)==tick:remaining.append(pid)
            except FileNotFoundError:pass
        if not remaining:break
        require(time.monotonic()<until,'Test processes remain; copy retained')
        time.sleep(.25)
    return True


def tree_plan(root,skip_logs=False):
    total=0;files=0
    require(root.is_dir() and not root.is_symlink(),'Expected real source directory')
    for parent,dirs,names in os.walk(root,followlinks=False):
        for name in names:
            path=Path(parent)/name;info=path.lstat()
            if skip_logs and skip_name(name):continue
            if stat.S_ISREG(info.st_mode):total+=info.st_size;files+=1
            elif not stat.S_ISLNK(info.st_mode):raise RuntimeError('Unsupported source file type')
    return total,files


def skip_name(name):
    value=name.lower()
    return (value.startswith(('shadowrun_xlive_lan_trace_', 'shadowrun_crash_', 'shadowrun-match-'))
            or value.endswith('.dmp') or value == 'players.ini')


def retain_match_logs(root, game_uid, destination=Path('/var/lib/shadowrun-ranked-live/match-diagnostics')):
    """Keep each Wine process/day log once, outside the result archive size limit."""
    require(root.parent == BASE and re.fullmatch('[0-9a-f]{32}', root.name), 'Unexpected match directory')
    destination.mkdir(mode=0o700, exist_ok=True)
    owner = destination.lstat()
    require(stat.S_ISDIR(owner.st_mode) and owner.st_uid == os.geteuid()
            and not owner.st_mode & 0o022, 'Invalid match log destination')
    saved = []
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(root, directory)
    try:
        game_fd = os.open('game', directory, dir_fd=root_fd)
    finally:
        os.close(root_fd)
    try:
        for name in sorted(os.listdir(game_fd)):
            if not re.fullmatch(r'Shadowrun-match-\d{8}-0x[0-9a-f]{8}-0x[0-9a-f]{8}\.log', name, re.I):
                continue
            info = os.stat(name, dir_fd=game_fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != game_uid or info.st_nlink != 1:
                continue
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=game_fd)
            with os.fdopen(fd, 'rb') as src:
                opened = os.fstat(fd)
                require(os.path.samestat(info, opened), 'Match log changed during retention')
                target = destination / (root.name + '-' + name)
                with tempfile.NamedTemporaryFile(dir=destination, delete=False) as tmp:
                    temp_path = Path(tmp.name)
                    try:
                        shutil.copyfileobj(src, tmp, 1024 * 1024)
                        tmp.flush()
                        os.fsync(tmp.fileno())
                        os.replace(temp_path, target)
                    finally:
                        temp_path.unlink(missing_ok=True)
                saved.append(target.name)
    finally:
        os.close(game_fd)
    return saved


def copy_tree(source,target,uid,gid,verify=False,share_resources=False):
    require(not target.exists(),'Test target already exists')
    progress=[0,0]
    verified=[];links=[]
    def copy_file(src,dst):
        before=Path(src).stat()
        digest=hashlib.sha256() if verify else None
        with open(src,'rb') as inp,open(dst,'xb') as out:
            while True:
                chunk=inp.read(1024*1024)
                if not chunk:break
                out.write(chunk);progress[0]+=len(chunk)
                if digest is not None:digest.update(chunk)
                if progress[0]-progress[1]>=512*1024*1024:
                    print('Copied %.1f GiB of this tree'%(progress[0]/GiB),flush=True);progress[1]=progress[0]
                time.sleep(.002)
        after=Path(src).stat()
        require((before.st_size,before.st_mtime_ns,before.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino),'Source file changed during copy; test stopped before launch')
        if verify:
            require(preflight.sha(Path(dst))==digest.hexdigest(),'Copied file verification failed: '+str(Path(src).relative_to(source)))
            verified.append((str(Path(src).relative_to(source)),before.st_size,digest.hexdigest()))
        shutil.copystat(src,dst,follow_symlinks=False)
        return dst
    require(not share_resources or (source/'Resources').is_dir() and not (source/'Resources').is_symlink(),'Expected shared Resources directory')
    shutil.copytree(source,target,symlinks=True,copy_function=copy_file,ignore=lambda parent,names:[n for n in names if skip_name(n) or (share_resources and Path(parent)==source and n=='Resources')])
    if share_resources:(target/'Resources').mkdir(mode=0o755)
    for parent,dirs,names in os.walk(target,followlinks=False):
        os.chown(parent,uid,gid)
        for n in dirs+names:
            p=Path(parent)/n
            os.chown(p,uid,gid,follow_symlinks=False)
            if verify and p.is_symlink():
                original=source/p.relative_to(target)
                links.append({'path':str(p.relative_to(target)),'link':os.readlink(p),'source_resolved':str(original.resolve()),'copy_resolved':str(p.resolve()),'copy_exists':p.exists()})
    if verify:
        return {'regular_files_verified':len(verified),'bytes_verified':sum(x[1] for x in verified),
                'resources':[{'path':n,'bytes':z,'sha256':h} for n,z,h in verified if Path(n).suffix.lower() in ('.data','.toc','.pws','.srr')],
                'symlinks':links[:200],'symlink_count':len(links)}


def isolated_config(root,uid,gid,capacity=2,slot=None):
    game_port=slot["game_port"] if slot else 11000
    name=slot["name"] if slot else "RI3 Private Test"
    require(type(capacity) is int and capacity in (2,4,8,10,12,14,16),'Invalid assigned capacity')
    for marker in ('Ranked-Series-2.ready', 'Ranked-Series-3.ready'):
        require(not os.path.lexists(root/'game'/marker), 'Unexpected series marker in cloned game')
    profile=root/'wine'/PROFILE
    require((root/'game').resolve()==root/'game' and (root/'wine').resolve()==root/'wine','Copied tree escapes test root')
    require(profile.resolve().is_relative_to(root/'wine'),'Copied profile escapes test Wine prefix')
    require(profile.is_dir() and not profile.is_symlink(),'Copied native profile missing')
    for directory in (root/'game',profile):
        path=directory/'DedicatedServer.ini'
        require(path.is_file() and not path.is_symlink(),'Expected copied native configuration')
        parser=configparser.ConfigParser(interpolation=None,strict=False)
        parser.optionxform=str
        parser.read_string(preflight.decode_ini(path.read_bytes()))
        section=next((s for s in parser.sections() if s.lower()=='config'),None)
        require(section is not None,'Native Config section missing')
        for key in list(parser[section]):
            if key.lower() in ('name','maxplayers'):del parser[section][key]
        parser[section]['Name']=name;parser[section]['MaxPlayers']=str(capacity)
        with path.open('w',encoding='utf-8',newline='\r\n') as f:parser.write(f,space_around_delimiters=False)
        os.chown(path,uid,gid)
    if slot and 'match_settings' in slot:
        import map_catalog
        settings=map_catalog.settings(slot['match_settings'])
        plan=settings.get('series',{})
        selected=plan['maps'] if plan.get('root')==slot['run_id'] and plan['leg']==1 else settings['map_index']
        for directory in (root/'game',profile):
            map_catalog.apply_rotation(directory,selected)
            os.chown(directory/'DedicatedServer.ini',uid,gid)
    online=root/'game/shadowrun_online.ini' 
    require(not online.is_symlink(),'Unexpected online INI symlink')
    online.write_text(f'[ShadowrunOnline]\nEnabled=1\nDirectoryIP=192.0.2.10\nDirectoryPort=3075\nAdvertiseIP=0.0.0.0\nAdvertisePort={game_port}\nMatchName={name}\n')
    os.chown(online,uid,gid)


def launch_command(run_id,root,account,assignment,share_resources=False,slot=None):
    if slot is not None:
        import slot_config
        slot_config.checked(slot,run_id)
    match_assignment.checked(assignment)
    require(assignment['run_id']==run_id,'Assignment belongs to another instance')
    unit=unit_name(run_id)
    properties={
        'Type':'exec','User':account.pw_name,'Group':str(account.pw_gid),
        'WorkingDirectory':str(root/'game'),'PrivateNetwork':'no','PrivateTmp':'yes',
        'ProtectSystem':'strict','ProtectHome':'read-only','ReadWritePaths':str(root),
        'ReadOnlyPaths':str(PUBLIC_GAME)+' '+str(PUBLIC_PREFIX),
        'NoNewPrivileges':'yes','ProtectKernelTunables':'yes','ProtectControlGroups':'yes',
        'AmbientCapabilities':'','CapabilityBoundingSet':'',
        'ExecStop':sys.executable+' '+str(root/'runner.py')+' --stop',
        'KillMode':'control-group','TimeoutStopSec':'15s','RuntimeMaxSec':'4200s',
        'MemoryMax':'1G','MemorySwapMax':'0','CPUQuota':'75%','TasksMax':'256','Nice':'10',
        'EnvironmentFile':'/etc/shadowrun-admission.env'}
    series = slot.get('match_settings', {}).get('series', {}) if slot else {}
    same_server_series = series.get('root') == run_id and series.get('leg') == 1
    if same_server_series:
        properties['RuntimeMaxSec']='11400s'
    if share_resources:
        properties['BindReadOnlyPaths']=str(PUBLIC_GAME/'Resources')+':'+str(root/'game/Resources')
    args=['systemd-run','--quiet','--collect','--unit='+unit]
    args+=['--property='+k+'='+v for k,v in properties.items()]
    if same_server_series:
        args.append('--setenv=SHADOWRUN_RANKED_BO3=1')
    if slot is not None:args+=['--setenv=SHADOWRUN_RQ5_PORT='+str(slot['game_port'])]
    args+=['--setenv=SHADOWRUN_RG3_ASSIGNMENT='+match_assignment.wire(assignment),
           '--setenv=WINEPREFIX='+str(root/'wine'),'--setenv=WINEDEBUG=-all','--setenv=WINEDLLOVERRIDES=dinput8=n,b','--setenv=SHADOWRUN_RI3_TAG='+assignment['owner_tag'],
           '/usr/bin/xvfb-run','-a','-s','-screen 0 1280x1024x24 -nolisten tcp',
           sys.executable,str(root/'runner.py')]
    return args


def public_snapshot():
    st=preflight.service_state()
    require(st.get('ActiveState')=='active' and st.get('WorkingDirectory')==str(PUBLIC_GAME),'Unexpected public service state')
    pid=preflight.locate_game(st['ControlGroup'])
    binaries=preflight.mapped_binaries(pid)
    require(binaries['shadowrun.exe']==PUBLIC_GAME/'Shadowrun.exe' and binaries['xlive.dll']==PUBLIC_GAME/'xlive.dll','Unexpected public paths')
    hashes={k:preflight.sha(v) for k,v in binaries.items()}
    require(preflight.accepted_public_build(hashes),'Public build is not an accepted A2d/DSG6/DSP1 template')
    selected=preflight.selected_environment((Path('/proc')/str(pid)/'environ').read_bytes())
    require(selected.get('WINEPREFIX')==str(PUBLIC_PREFIX),'Public Wine prefix changed')
    configs={str(p):preflight.sha(p) for p in (PUBLIC_GAME/'shadowrun_online.ini',PUBLIC_GAME/'DedicatedServer.ini',PUBLIC_PREFIX/PROFILE/'DedicatedServer.ini')}
    return {'state':st,'pid':pid,'ticks':preflight.ticks(pid),'hashes':hashes,'configs':configs,
            'network_namespace':os.readlink('/proc/'+str(pid)+'/ns/net')}


def public_stable(before):
    return public_snapshot()==before


def safe_remove(root,run_id):
    require(root==BASE/run_id and root.parent==BASE and not root.is_symlink(),'Unexpected cleanup target')
    require((root/'RI3-MARKER').read_text()==run_id,'Cleanup marker mismatch')
    require(shutil.rmtree.avoids_symlink_attacks,'Safe directory removal unavailable')
    shutil.rmtree(root)


def filtered_logs(root):
    lines=[]
    for path in sorted((root/'game').glob('Shadowrun_xlive_lan_trace_*.txt'))[:4]:
        with path.open('rb') as f:data=f.read(4*1024*1024).decode('utf-8','replace')
        for line in data.splitlines():
            if line.startswith(('A2','HOST10','XWSASendTo ','XSocketSendTo ','O192 ','RI3','BOUND_PORT ','O135 GAME_SOCKET','O182 BIND_RESULT','O135 DIRCFG',
                                'O181 LOCAL_XUID','O208 DEDI','O134 ADVERTISE','O134 UNADVERTISE','O211 ',
                                'RI3H ','XLocator','XSession','DSG','DSR','M94 ', 'DLL_PROCESS_ATTACH')):
                # O208 DEDIPROP includes native raw data; retain only registration lifecycle lines.
                if line.startswith('O208 DEDIPROP'):continue
                lines.append(line[:500])
    # RI3h retains the early failed joins as well as the later successful retry.
    return lines[-1200:]


def available_memory():
    mem={l.partition(':')[0]:l.partition(':')[2].strip() for l in Path('/proc/meminfo').read_text().splitlines()}
    return int(mem['MemAvailable'].split()[0])*1024



def performance_logs(root):
    """Bounded tail of DSP1-only diagnostics, kept separately from result evidence."""
    from collections import deque
    lines=deque(maxlen=12000)
    for path in sorted((root/'game').glob('Shadowrun_xlive_lan_trace_*.txt'))[:4]:
        if path.is_symlink() or not path.is_file():continue
        with path.open('rb') as f:
            f.seek(0,2);size=f.tell();start=max(0,size-32*1024*1024);f.seek(start)
            if start:f.readline()
            for raw in f:
                if raw.startswith((b'DSP1 START ',b'DSP1 FORMAT ',b'DSP1 WINDOW ',b'DSP1 CALLBACK ',b'DSP1 METADATA ')):
                    lines.append(raw[:1000].decode('utf-8','replace').rstrip('\r\n'))
    return list(lines)
