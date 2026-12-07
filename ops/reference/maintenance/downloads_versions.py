"""Preview or prune retired private game rollback inputs on the downloads VPS."""
from contextlib import ExitStack
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from urllib.parse import quote

HOST = '192.0.2.20'
PREFIX = 'private-channel'
ORIGIN = 'https://downloads.example.invalid/' + PREFIX + '/releases/'
FAMILY = re.compile(r'1\.5\.0\.([0-9]{2,4})')
SHA = re.compile(r'[0-9a-f]{64}')
REQUIRED = {'Shadowrun.exe', 'xlive.dll', 'd3d9.dll'}
LIMIT = 32 * 1024 * 1024
TRUST_ROOT = Path('/')
OWNER = 0

def check(ok, why):
    if not ok:
        raise ValueError(why)

def number(v):
    match = FAMILY.fullmatch(v)
    return int(match.group(1)) if match else None

def info(path):
    s = path.lstat()
    return (s.st_dev, s.st_ino, s.st_uid, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_blocks)

def directory(p):
    check(p.is_relative_to(TRUST_ROOT), 'Path outside host root')
    for q in (p, *p.parents):
        s = q.lstat()
        check(stat.S_ISDIR(s.st_mode) and s.st_uid == OWNER and not s.st_mode & 0o022, 'Untrusted directory ' + str(q))
        if q == TRUST_ROOT: break

def regular(p):
    directory(p.parent)
    s = info(p)
    check(stat.S_ISREG(s[3]) and s[2] == OWNER and not s[3] & 0o022 and s[4] == 1, 'Untrusted file ' + str(p))
    return s

def read(p):
    before = regular(p)
    check(before[5] <= LIMIT, 'Metadata exceeds size limit')
    data = p.read_bytes()
    check(before == regular(p), 'Metadata changed')
    def unique(pairs):
        obj = dict(pairs)
        check(len(obj) == len(pairs), 'Duplicate metadata field')
        return obj
    return json.loads(data, object_pairs_hook=unique), before

def manifest(path, version=None):
    m, s = read(path)
    check(isinstance(m, dict) and m.get('schemaVersion') == 1 and m.get('executable') == 'Shadowrun.exe'
          and isinstance(m.get('version'),str) and (version is None or m['version']==version), 'Unexpected game manifest')
    files = m.get('files')
    check(isinstance(files,list) and 2 <= len(files) <= 50000 and SHA.fullmatch(m.get('launcherSetupSha256','')), 'Invalid game manifest')
    seen = {}
    for item in files:
        name = item['path']
        check(isinstance(name,str) and len(name)<512 and all(part not in ('','.','..') for part in name.split('/'))
              and not any(ord(c)<32 or c in ':\\' for c in name), 'Invalid game filename')
        check(name.lower() not in seen and type(item['size']) is int and item['size']>=0
              and SHA.fullmatch(item['sha256']) and item['mode'] in ('managed','seed'), 'Invalid game file metadata')
        prefix, sep, release = item['url'].removeprefix(ORIGIN).partition('/')
        check(item['url'].startswith(ORIGIN) and re.fullmatch(r'(?:[0-9]+(?:\.[0-9]+){1,3}|pkg5-\d{8}-\d{6})',prefix)
              and sep and release == quote(name,safe='/'), 'Unexpected game asset URL')
        seen[name.lower()] = item
    check({x.lower() for x in REQUIRED} <= seen.keys(), 'Required game files missing')
    return m, s

def identity(man):
    return {k:v for k,v in man.items() if k != 'launcherSetupSha256'}

def digest(p, snapshot):
    with p.open('rb') as f:
        h = hashlib.file_digest(f, 'sha256').hexdigest()
    check(regular(p) == snapshot, 'Asset changed during verification')
    return h

def idle():
    addresses=json.loads(subprocess.check_output(['ip','-j','-4','addr','show'], timeout=15))
    check(any(a.get('local')==HOST for link in addresses for a in link.get('addr_info',[])), 'Wrong downloads VPS')
    for args in (['list-units','--state=active,activating,deactivating,reloading','--type=service'],
                 ['list-jobs']):
        result=subprocess.check_output(['systemctl',*args,'--plain','--no-pager','--no-legend','--full'],text=True,timeout=15)
        check(not re.search(r'\bshadowrun-(?:gu(?:[0-9]+-player|3-(?:publish|rollback))|pkg[0-9]+-(?:publish|rollback|game|launcher))[^\s]*\.service\b',result),
              'A player publication or restore is active or pending')

def plan(root, state, incoming):
    live, _ = manifest(root/'stable.json')
    version=live['version']
    check(number(version) is not None, 'Unrecognized live release family')
    keep=[version]
    candidates=[]
    bypass=[]
    chain=[]
    head=live
    for _ in range(512):
        v=head['version']
        if number(v) is None:
            break
        folder=state/('gu3-'+v)
        if not folder.exists():
            break
        completed, _=manifest(folder/'published.json',v)
        check(identity(completed)==identity(head), 'Publication records diverge at '+v)
        path=folder/'stable.json'
        if not path.exists():
            break
        prev, old=manifest(path)
        older=prev['version']
        if number(older) is not None:
            check(number(older)<number(v),'Non-descending game rollback history')
        chain.append((v,folder,older,old,completed))
        if len(keep)<3:
            check(prev['launcherSetupSha256']==live['launcherSetupSha256'], 'Launcher changed across a retained rollback')
            keep.append(older)
        head=prev
    check(len(keep)==3 and len(chain)>=2, 'Cannot verify two previous game versions from the published rollback chain')
    eligible=chain[len(keep):] # Keep verified private inputs for all three playable versions.
    # Oldest first so an interrupted cleanup can resume from the same live chain.
    preserve_chain=False
    for v, folder, older, old, completed in reversed(eligible):
        if set(p.name for p in folder.iterdir())!={'stable.json','published.json'}:
            preserve_chain=True
            bypass.append(v+' private backup has additional entries')
            continue
        stage=incoming/('gu3-'+v)
        if stage.exists():
            try:
                patch,_=read(stage/'patch.json')
                check(patch['schema']=='shadowrun.gu3.patch.v1' and patch['version']==v and patch['baseVersion']==older,'unexpected descriptor')
                entries=patch['files']
                check(isinstance(entries,dict) and 1<=len(entries)<=50000,'unexpected patch scope')
                by_name={i['path']:i for i in completed['files']}
                verified=[]
                for n, expected in entries.items():
                    item=by_name[n]
                    check(item['url']==ORIGIN+v+'/'+quote(n,safe='/') and all(item[k]==expected[k] for k in ('sha256','size','mode')),'unbound incoming asset')
                    source=stage/'Payload'/PurePosixPath(n)
                    if not os.path.lexists(source): continue
                    public=root/'releases'/v/PurePosixPath(n)
                    ss,ps=regular(source),regular(public)
                    check(ss[:2]!=ps[:2] and ss[5]==ps[5]==item['size'], 'size or inode mismatch')
                    check(digest(source,ss)==digest(public,ps)==item['sha256'],'incoming or published checksum mismatch')
                    verified.append((v,'private upload '+n,source,ss,public,ps))
                candidates.extend(verified)
            except (OSError,ValueError,TypeError,KeyError) as exc:
                # Keep the rollback proof for any future inspection or verification.
                preserve_chain=True
                bypass.append(v+' unmatched incoming kit')
                continue
        if not preserve_chain:
            candidates.append((v,'private rollback pointer to '+older,folder/'stable.json',old,None,None))
    skipped_note='Oldest verified private transition starts at '+chain[-1][0] if chain else 'No verified transitions'
    return keep,candidates,bypass+[skipped_note],chain

def run(action, root, state, incoming, hostcheck=idle, staging=None):
    if staging is None: staging=state.parent
    lock=state/'publish.lock'
    regular(lock)
    with ExitStack() as stack:
        def acquire(path):
            regular(path)
            f=stack.enter_context(path.open('rb'))
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for path in sorted(staging.glob('shadowrun-gu[0-9]*-player-input/submit.lock')):
            if re.fullmatch(r'shadowrun-gu[0-9]+-player-input',path.parent.name): acquire(path)
        acquire(lock)
        hostcheck()
        keep, candidates, skipped, chain=plan(root,state,incoming)
        results=[]; removed=0
        for v, kind, path, snap, retained, retained_snap in candidates:
            check(regular(path)==snap and (retained is None or regular(retained)==retained_snap),'Proof changed before cleanup')
            size=snap[8]*512
            results.append(dict(version=v,item=kind,allocated_bytes=size))
            if action=='apply':
                path.unlink()
                removed+=size
        return dict(host=HOST,operation=action,keep_versions=keep,eligible_count=len(results),eligible_bytes=sum(x['allocated_bytes'] for x in results),
                    removed_count=len(results) if action=='apply' else 0,removed_bytes=removed,candidates=results,skipped=skipped)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('preview','apply'),nargs='?',default='preview')
    args=p.parse_args()
    try:
        check(os.geteuid()==0,'Root SSH login required')
        print(json.dumps(run(args.action,Path('/srv/shadowrun-test-downloads/public')/PREFIX,
                             Path('/var/lib/shadowrun-pkg5'),Path('/srv/shadowrun-pkg5-incoming')),indent=2))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        sys.exit('Downloads retention stopped. '+str(exc))
