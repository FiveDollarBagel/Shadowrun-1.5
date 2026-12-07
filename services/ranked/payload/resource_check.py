"""Read-only inventory of the two user-identified resource pairs; never restores."""
import hashlib, os, stat
from pathlib import Path
from compare import signature_report
import preflight

BASE=Path('/opt/shadowrun-dedicated')

def read_checked(path, limit, contents=False):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError('Unexpected file type or size')
        digest=hashlib.sha256();chunks=[];total=0
        while True:
            data=stream.read(min(1024*1024,limit+1-total))
            if not data:break
            total+=len(data)
            if total>limit:raise ValueError('File grew beyond limit')
            digest.update(data)
            if contents:chunks.append(data)
        after=os.fstat(stream.fileno())
        current=path.stat(follow_symlinks=False)
        def identity(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if identity(before)!=identity(after) or identity(after)!=identity(current) or total!=before.st_size:
            raise ValueError('File changed during inventory')
        return {'bytes':total,'sha256':digest.hexdigest()},b''.join(chunks)

def collect():
    result={'restored':False,'data_authenticity_verified':False,'pairs':{}}
    try:
        _,exe=read_checked(BASE/'game/Shadowrun.exe',32*1024*1024,True)
        if hashlib.sha256(exe).hexdigest()!=preflight.EXPECTED_EXE:
            raise ValueError('Unexpected reference executable')
    except (OSError,ValueError) as exc:
        result['error_type']=type(exc).__name__;return result
    for label,folder in (('active','game'),('candidate','Shadowrun - Multiplayer Test')):
        row={};result['pairs'][label]=row
        try:
            root=BASE/folder/'Resources'
            row['toc'],toc=read_checked(root/'game.toc',4*1024*1024,True)
            row['toc_signature']=signature_report(exe,toc)
            row['data'],_=read_checked(root/'game.data',512*1024*1024)
        except (OSError,ValueError) as exc:row['error_type']=type(exc).__name__
    a=result['pairs']['active'];b=result['pairs']['candidate']
    for key in ('toc','data'):
        if key in a and key in b:result[key+'_identical']=a[key]==b[key]
    # A valid TOC signature does not authenticate its separate game.data here.
    return result
