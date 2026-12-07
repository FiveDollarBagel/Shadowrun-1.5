"""RI1 read-only live-server inventory. Never outputs credentials or raw environments."""
import argparse
import configparser
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys
import tarfile

SERVICE='shadowrun-dedicated.service'
EXPECTED_EXE='0744afeb29d25a62cc6db9e02927851255ae9a723d0b6cadd53a9eb28c001b1a'
EXPECTED_DLL='81046d67371ef4ba3a7a9777534476484365ff8204ee670df3a4acc42b2fcd4e'
# Public template identities only. Ranked payload identity remains independently pinned.
ACCEPTED_PUBLIC_DLLS=frozenset((EXPECTED_DLL, '88ae24481c03829221664f12ae2ddcc786ee3752705b2072d2c813aaf1e2085c',
    '282e29c4a34593dce6662bb8bf7602fe260b4305f1106683ff9fcd38da56a089'))

def accepted_public_build(hashes):
    return (isinstance(hashes,dict) and set(hashes)=={'shadowrun.exe','xlive.dll'}
            and hashes['shadowrun.exe']==EXPECTED_EXE
            and hashes['xlive.dll'] in ACCEPTED_PUBLIC_DLLS)
PROPERTIES=('ActiveState','SubState','MainPID','ControlGroup','User','WorkingDirectory')


def run(args):
    return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=15,check=True).stdout


def service_state():
    text=run(['systemctl','show',SERVICE]+['--property='+p for p in PROPERTIES])
    result={}
    for line in text.splitlines():
        key,sep,value=line.partition('=')
        if sep and key in PROPERTIES:result[key]=value
    return result


def ticks(pid,proc=Path('/proc')):
    fields=(proc/str(pid)/'stat').read_text().rsplit(')',1)[1].split()
    return int(fields[19])


def dedicated_cmdline(raw):
    fields=raw.decode('utf-8','replace').split('\0')
    return bool(fields and fields[0].replace('\\','/').split('/')[-1].lower()=='shadowrun.exe'
                and '-dedicated' in [s.lower() for s in fields[1:]])


def locate_game(group,proc=Path('/proc'),cgroups=Path('/sys/fs/cgroup')):
    parts=Path(group).parts
    if not group.startswith('/system.slice/') or '..' in parts:raise ValueError('Unexpected service group')
    base=cgroups/group.lstrip('/')
    files=[base/'cgroup.procs']+sorted(base.glob('**/cgroup.procs'))
    if len(files)>64:raise ValueError('Service group too large')
    ids=set()
    for p in files:
        if p.exists():ids.update(int(x) for x in p.read_text().split())
    if len(ids)>1024:raise ValueError('Service group too large')
    matches=[]
    for pid in sorted(ids):
        try:
            if dedicated_cmdline((proc/str(pid)/'cmdline').read_bytes()):matches.append(pid)
        except FileNotFoundError:pass
    if len(matches)!=1:raise ValueError('Expected exactly one dedicated game in service group')
    return matches[0]


def selected_environment(raw):
    allowed={b'WINEPREFIX',b'WINEARCH',b'HOME',b'DISPLAY'}
    result={}
    for field in raw.split(b'\0'):
        key,sep,value=field.partition(b'=')
        if sep and key in allowed:result[key.decode()]=value.decode('utf-8','replace')
    return result


def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def mapped_binaries(pid):
    paths={name:set() for name in ('shadowrun.exe','xlive.dll')}
    for line in (Path('/proc')/str(pid)/'maps').read_text().splitlines():
        fields=line.split(None,5)
        if len(fields)!=6:continue
        text=fields[5].replace('\\040',' ').replace('\\134','\\')
        name=Path(text).name.lower()
        if name in paths:paths[name].add(text)
    if any(len(v)!=1 for v in paths.values()):raise ValueError('Mapped game binaries missing or ambiguous')
    return {k:Path(next(iter(v))) for k,v in paths.items()}


def decode_ini(raw):
    if raw.startswith((b'\xff\xfe',b'\xfe\xff')):return raw.decode('utf-16')
    try:return raw.decode('utf-8-sig')
    except UnicodeError:return raw.decode('cp1252')


def clean_ini(raw,filename):
    """Allowlist values only; never return raw sections, passwords, keys or login."""
    if len(raw)>262144:raise ValueError('INI exceeds limit')
    cfg=configparser.ConfigParser(interpolation=None,strict=False)
    cfg.read_string(decode_ini(raw))
    result={}
    for section in cfg.sections():
        values={k.lower():v for k,v in cfg.items(section)}
        if section.lower()=='shadowrunonline':
            result['ShadowrunOnline']={k:values[k] for k in ('enabled','directoryip','directoryport','advertiseip','advertiseport','matchname','mapname','gametype') if k in values}
        if section.lower()=='config' and filename.lower()=='dedicatedserver.ini':
            result['Config']={k:values[k] for k in ('name','maxplayers','serverflags','goldonly','kbpsbandwidthcap','usefixedbandwidth') if k in values}
            result['Config']['password_configured']=bool(values.get('password','').strip())
        if section.lower() in ('maplist','maporder','gametypes'):
            allowed={}
            for key,value in values.items():
                if key=='count' and value.isdigit():allowed[key]=value
                elif (key.isdigit() or re.fullmatch(r'(?:map|gametype)\d+',key)) and (value in ('DeathMatch','CTF','Extraction') or re.fullmatch(r'[a-zA-Z0-9_\\:./ -]{1,240}',value) and 'lobby' in value.lower()):allowed[key]=value
            if allowed:result[section]=allowed
    return result


def config_inventory(directory):
    rows=[]
    if not directory.is_dir():return rows
    for p in sorted(directory.iterdir()):
        if p.is_file() and p.suffix.lower()=='.ini':
            row={'file':p.name,'size':p.stat().st_size}
            if p.name.lower() in ('dedicatedserver.ini','maplist.ini','shadowrun_online.ini'):
                try:
                    with p.open('rb') as f:row['settings']=clean_ini(f.read(262145),p.name)
                except Exception as exc:row['parse_error']=type(exc).__name__
            # Unknown INIs are listed by name/size only; their contents are never read.
            rows.append(row)
            if len(rows)>=64:break
    return rows


def udp_rows(text,inodes=None):
    rows=[]
    for line in text.splitlines()[1:]:
        fields=line.split()
        if len(fields)<10:continue
        try:
            inode=fields[9];ip,port=fields[1].split(':');p=int(port,16)
        except (ValueError,IndexError):continue
        if inodes is None or inode in inodes:rows.append({'local_address_hex':ip,'port':p,'inode':inode})
    return rows


def socket_inventory(pid):
    proc=Path('/proc')/str(pid);inodes=set()
    fds=list((proc/'fd').iterdir())
    if len(fds)>8192:raise ValueError('Too many descriptors')
    for fd in fds:
        try:value=os.readlink(fd)
        except FileNotFoundError:continue
        m=re.fullmatch(r'socket:\[(\d+)\]',value)
        if m:inodes.add(m[1])
    owned=[];used=set()
    for name in ('udp','udp6','tcp','tcp6'):
        path=proc/'net'/name
        if path.exists():
            text=path.read_text();all_rows=udp_rows(text)
            used.update(r['port'] for r in all_rows)
            if name.startswith('udp'):owned.extend(dict(r,table=name) for r in all_rows if r['inode'] in inodes)
    candidates=[{'game_port':p,'secondary_port':p+10} for p in (11000,12000,13000) if p not in used and p+10 not in used]
    return {'game_udp_sockets':owned,'unused_candidate_pairs':candidates,'ports_reserved':False}


def folder_bytes(path):
    try:return int(run(['du','-s','-B1','-x','--',str(path)]).split()[0])
    except Exception:return None


def collect():
    if sys.platform!='linux' or os.geteuid()!=0:raise ValueError('Run as root on the existing Ubuntu VPS')
    before=service_state()
    if before.get('ActiveState')!='active':raise ValueError('Public dedicated service is not active')
    pid=locate_game(before.get('ControlGroup',''));started=ticks(pid)
    account=pwd.getpwuid((Path('/proc')/str(pid)).stat().st_uid)
    binaries=mapped_binaries(pid)
    game=binaries['shadowrun.exe'].parent
    if binaries['xlive.dll'].parent!=game:raise ValueError('Binaries are in different folders')
    env=selected_environment((Path('/proc')/str(pid)/'environ').read_bytes())
    prefix=Path(env.get('WINEPREFIX',str(Path(env.get('HOME',account.pw_dir))/'.wine')))
    if not prefix.is_absolute() or not prefix.is_dir():raise ValueError('Wine prefix unavailable')
    report={'version':'RI1','read_only':True,'rank_updates':False,'service':before,
            'process':{'pid':pid,'start_ticks':started,'linux_user':account.pw_name,'uid':account.pw_uid},
            'game_directory':str(game),'wine':{'prefix':str(prefix),'arch':env.get('WINEARCH'),'display':env.get('DISPLAY')},
            'binaries':{name:{'path':str(p),'sha256':sha(p),'size':p.stat().st_size} for name,p in binaries.items()},
            'game_ini_files':config_inventory(game),'profiles':[], 'launch_scripts':[]}
    report['accepted_build']=(accepted_public_build({k:report['binaries'][k]['sha256'] for k in ('shadowrun.exe','xlive.dll')}))
    users=prefix/'drive_c/users'
    if users.is_dir():
        for user in sorted(users.iterdir())[:32]:
            for relative in ('AppData/Roaming/Microsoft/Shadowrun','Application Data/Microsoft/Shadowrun'):
                directory=user/relative
                if directory.is_dir():
                    resolved=str(directory.resolve())
                    if not any(x['directory']==resolved for x in report['profiles']):report['profiles'].append({'directory':resolved,'ini_files':config_inventory(directory)})
    for name in ('INSTALL_AND_LAUNCH_TEST_SERVER.cmd','run-shadowrun.sh'):
        candidates=(game/name,game.parent/name)
        for p in candidates:
            if p.is_file():
                item={'path':str(p),'size':p.stat().st_size,'sha256':sha(p)}
                # Metadata only. Do not collect script commands that could embed a credential.
                report['launch_scripts'].append(item)
    mem={}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key,_,value=line.partition(':')
        if key in ('MemTotal','MemAvailable','SwapTotal','SwapFree'):mem[key]=int(value.split()[0])*1024
    disk=shutil.disk_usage(game)
    report['resources']={'memory_bytes':mem,'cpu_count':os.cpu_count(),'disk_free_bytes':disk.free,
                         'game_allocated_bytes':folder_bytes(game),'wine_allocated_bytes':folder_bytes(prefix)}
    report['network']=socket_inventory(pid)
    report['tools']={n:shutil.which(n) for n in ('wine','wineboot','wineserver','xvfb-run','systemd-run','unshare','ip','cp')}
    # Read-only listing of capability availability, not attempts to use it.
    report['admission_key_file_present']=Path('/etc/shadowrun-admission.env').is_file()
    report['public_unchanged_during_check']=(service_state()==before and ticks(pid)==started)
    report['ready_for_instance_design']=bool(report['accepted_build'] and report['public_unchanged_during_check'] and report['profiles'])
    report['notes']=['No game/service/configuration changes made.','Candidate ports were observed unused, not reserved.',
                     'AdvertisePort is not a bind-port override in current DLL.',
                     'Windows PID-derived server tags require isolation review for multiple Wine prefixes.',
                     'No raw environment, key, password, auth account data or game trace was collected.']
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();os.umask(0o077)
    args.output.mkdir(mode=0o700,parents=True,exist_ok=True)
    status=1
    try:
        report=collect();status=0
        (args.output/'RI1-REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
        summary=['Shadowrun RI1 - read-only instance preflight',
                 'Accepted public dedicated build matched: '+str(report['accepted_build']),
                 'Public process stayed unchanged during check: '+str(report['public_unchanged_during_check']),
                 'Native game configuration locations found: '+str(len(report['profiles'])),
                 'Game directory: '+report['game_directory'],
                 'Free disk GiB: '+str(round(report['resources']['disk_free_bytes']/1024**3,2)),
                 'Available memory MiB: '+str(round(report['resources']['memory_bytes']['MemAvailable']/1024**2)),
                 'No game, service, auth, directory, firewall or configuration changes.']
        (args.output/'RI1-REPORT.txt').write_text('\n'.join(summary)+'\n')
        print('\n'.join(summary))
    except Exception as exc:
        # Parser/process exceptions can contain sensitive raw input; class only.
        (args.output/'RI1-ERROR.txt').write_text('Read-only inventory did not complete: '+type(exc).__name__+'\nNo game or service changes were attempted.\n')
        print('RI1 could not complete: '+type(exc).__name__)
    archive=args.output.with_suffix('.tar.gz')
    with tarfile.open(archive,'x:gz') as tar:
        for name in ('RI1-REPORT.json','RI1-REPORT.txt','RI1-ERROR.txt'):
            path=args.output/name
            if path.is_file():tar.add(path,arcname=name,recursive=False)
    print('DONE: '+str(archive),flush=True)
    return status

if __name__=='__main__':sys.exit(main())
