"""RQ4: shared Resources mounted read-only inside each game unit only."""
import hashlib
import json
import os
from pathlib import Path
import stat

INVENTORY=Path('/etc/shadowrun-ranked-live/resources.json')


def require(ok,message):
    if not ok:raise RuntimeError(message)


def inventory(root):
    root=Path(root)
    require(root.is_dir() and not root.is_symlink(),'Resources must be a real directory')
    rows=[]
    for parent,dirs,files in os.walk(root,followlinks=False):
        for name in sorted(dirs+files):
            p=Path(parent)/name;s=p.lstat()
            require(stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode),'Resources contains a link or special file')
            rows.append([p.relative_to(root).as_posix(),s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,stat.S_IFMT(s.st_mode)])
    rows.sort()
    require((root/'game.toc').is_file() and (root/'game.data').is_file(),'Expected game.toc/game.data')
    return {'schema':'shadowrun.rq4.resources.v1','root':str(root.resolve()),'entries':rows,
            'bytes':sum(r[3] for r in rows if r[6]==stat.S_IFREG),
            'metadata_sha256':hashlib.sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()}


def verified(root,path=INVENTORY):
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'Untrusted resource inventory')
    saved=json.loads(path.read_text());current=inventory(root)
    require(saved==current,'Shared resources changed since setup; stop and review the asset version')
    return {'shared_read_only':True,'resource_bytes_not_copied':current['bytes'],
            'metadata_sha256':current['metadata_sha256'],'content_authenticity_verified':False}


def private_game_bytes(root,skip):
    total=0
    for parent,dirs,files in os.walk(root,followlinks=False):
        if Path(parent)==root:dirs[:]=[d for d in dirs if d!='Resources']
        for name in files:
            p=Path(parent)/name
            if not skip(name) and p.is_file() and not p.is_symlink():total+=p.stat().st_size
    return total


def verify_mount(pid,root,source,proc=Path('/proc')):
    target=str(root/'game/Resources')
    rows=[l.split() for l in (proc/str(pid)/'mountinfo').read_text().splitlines()]
    matches=[r for r in rows if len(r)>6 and r[4].replace('\\040',' ')==target]
    require(len(matches)==1 and 'ro' in matches[0][5].split(','),'Game Resources mount is not read-only')
    mounted=proc/str(pid)/'root'/target.lstrip('/')/'game.toc'
    a=mounted.stat();b=(source/'game.toc').stat()
    require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),'Game is not using the intended shared Resources')
    return True
