"""Receive a complete player publication over one SSH invocation and launch a durable job."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

STAGING = Path('/var/lib/shadowrun-1510-player-input')
UNIT = 'shadowrun-1510-player'
NAMES = {'patch.json', 'Payload/xlive.dll', 'Tools/hosting.json', 'Tools/pkg5_support.py', 'Tools/publish_patch.py'}
PUBLIC_IP = '192.0.2.20'

def busy():
    print('Player publication or submission is running. Use CHECK.', flush=True)
    raise SystemExit(2)

def job_idle():
    proc = subprocess.run(['systemctl', 'show', UNIT+'.service', '-p', 'LoadState', '-p', 'ActiveState'],
                          text=True, capture_output=True)
    props = dict(line.split('=',1) for line in proc.stdout.splitlines() if '=' in line)
    if props.get('LoadState') == 'not-found' and proc.returncode in (0,4):
        return True
    if proc.returncode or 'ActiveState' not in props:
        raise RuntimeError('Could not verify publication job status.')
    return props['ActiveState'] in ('failed', 'inactive')

def trusted_directory(path):
    for part in (path, *path.parents):
        st = part.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise RuntimeError('Untrusted publication path: '+str(part))

def stage(digests, payload, root=STAGING):
    if set(digests)!=NAMES or any(not re.fullmatch('[a-f0-9]{64}', h) for h in digests.values()):
        raise ValueError('Incomplete player file list.')
    if set(payload)!=NAMES:
        raise ValueError('Incomplete player payload.')
    ident = hashlib.sha256(json.dumps(digests,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    dest = root / ident
    tmp = Path(tempfile.mkdtemp(dir=root))
    try:
        for name, wanted in digests.items():
            data = base64.b64decode(payload[name], validate=True)
            if hashlib.sha256(data).hexdigest()!=wanted:
                raise ValueError('Upload checksum mismatch: '+name)
            f = tmp/name
            f.parent.mkdir(exist_ok=True)
            f.write_bytes(data)
        if not dest.exists():
            tmp.rename(dest)
        trusted_directory(dest)
        for name, wanted in digests.items():
            f=dest/name
            trusted_directory(f.parent)
            st=f.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or hashlib.sha256(f.read_bytes()).hexdigest()!=wanted:
                raise ValueError('Staged file checksum mismatch: '+name)
        return dest
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)

def submit(action, digests, payload):
    if os.geteuid()!=0 or action not in ('preflight','publish','rollback','check'):
        raise ValueError('Invalid player publication request.')
    addresses=json.loads(subprocess.check_output(['ip','-j','-4','addr','show']))
    if not any(a.get('local')==PUBLIC_IP for link in addresses for a in link.get('addr_info',[])):
        raise RuntimeError('Wrong downloads VPS.')
    if not job_idle():
        busy()
    if action=='check':
        lock_path = STAGING / 'submit.lock'
        if lock_path.exists():
            trusted_directory(STAGING)
            with lock_path.open('rb') as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    busy()
                if not job_idle():
                    busy()
        print('No active publication job.')
        return
    os.umask(0o077)
    trusted_directory(STAGING.parent)
    STAGING.mkdir(mode=0o700,exist_ok=True)
    trusted_directory(STAGING)
    with (STAGING/'submit.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            busy()
        if not job_idle():
            busy()
        path=stage(digests,payload)
        program=['/usr/bin/python3','-B',str(path/'Tools/publish_patch.py')]
        if action=='preflight':
            subprocess.run(program+['preflight'],check=True)
            print('Downloads host and source version verified.')
            return
        print('Publication journal: journalctl -u '+UNIT+'.service --no-pager -n 60',flush=True)
        proc=subprocess.run(['systemd-run','--wait','--collect','--unit='+UNIT,
                            '--property=Type=exec','--property=RuntimeMaxSec=1800',*program,action])
        if proc.returncode:
            raise RuntimeError('Player job failed. Check the result and journal before proceeding.')
