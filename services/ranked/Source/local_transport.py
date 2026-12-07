"""Restricted filesystem handoff; no SSH, remote shell, or root in the bot."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import time

from live_bridge import checked_assignment
from account_envelope import make_envelope
from queue_core import canonical,require

BUS=Path('/var/lib/shadowrun-ranked-live')


def publish(path,data):
    # Exclusive immutable request; retries read the existing request only.
    raw=canonical(data).encode()
    if path.exists():
        require(not path.is_symlink() and path.stat().st_size<=8192 and path.read_bytes()==raw, 'Existing request differs; no overwrite')
        return
    tmp=path.with_name(path.name+'.tmp-'+str(os.getpid()))
    with tmp.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    try:os.link(tmp,path)
    finally:tmp.unlink()


class LocalTransport:
    def __init__(self,root,bus=BUS):self.root=Path(root);self.bus=Path(bus)
    async def preflight(self):
        p=self.bus/'responses/health.json'
        h=json.loads(p.read_text())
        require(h.get('version')=='RQ4' and 0<=time.time()-h['updated']<30,'Local match worker is not healthy')
    async def launch(self,assignment,account_links=None,match_settings=None):
        checked_assignment(assignment)
        from queue_request import make
        publish(self.bus/'requests'/(assignment['run_id']+'.json'),make(assignment,account_links,match_settings))
    async def status(self,assignment):
        checked_assignment(assignment)
        p=self.bus/'responses'/(assignment['run_id']+'.json')
        require(p.stat().st_size<16384,'Worker response too large')
        status=json.loads(p.read_text())
        require(status.get('run_id')==assignment['run_id'] and status.get('assignment_digest')==hashlib.sha256(canonical(assignment).encode()).hexdigest()
                and status.get('phase') in ('preparing','ready','in_progress','match_complete','closing','finished','review','launch_denied'),'Worker response binding mismatch')
        return status
    async def download(self,mid):
        from ssh_bridge import remote
        remote(mid) # UUID validation only; no SSH call.
        out=self.root/'Results';out.mkdir(exist_ok=True)
        src=self.bus/'responses'/(mid+'.tar.gz')
        dest=out/('shadowrun-rq4-server-'+mid+'.tar.gz')
        tmp=dest.with_suffix('.part');shutil.copyfile(src,tmp);os.replace(tmp,dest)
        return dest
    async def diagnostic(self,mid):
        from ssh_bridge import remote
        remote(mid)
        p=self.bus/'responses'/(mid+'.json')
        return p.read_bytes()[:16384]
    async def stop(self,mid):
        from ssh_bridge import remote
        remote(mid)
        publish(self.bus/'requests'/(mid+'.stop'),{'run_id':mid})
