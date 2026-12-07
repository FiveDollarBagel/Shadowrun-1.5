"""Authenticated SSH control plane for the bounded RQ3 test. No shell=True."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

from live_bridge import checked_assignment
from queue_core import canonical, require

TARGET='root@192.0.2.10'
OPTIONS=['-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=20',
         '-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2']
PAYLOAD_NAMES=('joinable.py map_label.py match_assignment.py result_inbox.py lifecycle.py runner.py resource_trace.py '
    'preflight.py window_snapshot.py resource_check.py compare.py wire_observer.py instance_results.py '
    'ready_capture.py assigned_results.py single_match.py live_delivery.py delivery.py observation_intake.py '
    'observer.py scoreboard.py scoreboard_report.py export_results.py xlive.dll binary-hashes.json rq3_runner.py').split()


def remote(mid):
    require(isinstance(mid,str) and re.fullmatch('[0-9a-f]{32}',mid),'Invalid run ID')
    return '/tmp/shadowrun-rq3-kit-'+mid


def child_environment():
    # No bot token is inherited by SSH/SCP or forwarded to the server.
    return {k:v for k,v in os.environ.items() if k!='SHADOWRUN_QUEUE_BOT_TOKEN'}


async def command(args,timeout=60):
    proc=await asyncio.create_subprocess_exec(*args,stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,env=child_environment())
    try:
        out,err=await asyncio.wait_for(proc.communicate(),timeout)
    except BaseException:
        if proc.returncode is None:proc.kill()
        await proc.wait()
        raise
    # Do not log remote output/environment. Commands have no interpolated user text.
    require(proc.returncode==0,'SSH/SCP command failed. Check connectivity and the desktop SSH key; no automatic relaunch.')
    require(len(out)<1024*1024,'Unexpected SSH response size')
    return out


class Transport:
    def __init__(self,root,run_command=command):
        self.root=Path(root).resolve();self.call=run_command
        self.ssh=shutil.which('ssh');self.scp=shutil.which('scp')
        require(self.ssh and self.scp,'Windows OpenSSH ssh/scp are required')

    async def preflight(self):
        # Connectivity check only; no configuration reads or mutations.
        out=await self.call([self.ssh,*OPTIONS,TARGET,'printf RQ3-SSH-OK'])
        require(out==b'RQ3-SSH-OK','SSH preflight did not pass')

    async def launch(self,assignment):
        checked_assignment(assignment)
        mid=assignment['run_id'];dest=remote(mid)
        local=self.root/'State'/'Runs'/mid
        local.mkdir(parents=True,exist_ok=False)
        (local/'assignment.json').write_text(canonical(assignment),encoding='utf-8')
        (local/'roster.json').write_text(canonical(assignment['roster']),encoding='utf-8')
        files=[self.root/'payload'/n for n in PAYLOAD_NAMES]+[local/'assignment.json',local/'roster.json']
        require(all(p.is_file() for p in files),'Incomplete RQ3 payload')
        manifest={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        mp=local/'RQ3-PAYLOAD.json';mp.write_text(canonical(manifest),encoding='utf-8')
        # mkdir (no -p) and exclusive remote start marker prevent replay.
        await self.call([self.ssh,*OPTIONS,TARGET,'mkdir -m 700 '+dest])
        await self.call([self.scp,*OPTIONS,*map(str,files),str(mp),TARGET+':'+dest+'/'],timeout=180)
        await self.call([self.ssh,*OPTIONS,TARGET,'python3 '+dest+'/rq3_runner.py check --run-id '+mid])
        await self.call([self.ssh,*OPTIONS,TARGET,
            'systemd-run --quiet --collect --unit=shadowrun-rq3-controller-'+mid+
            ' --property=Type=exec --property=RuntimeMaxSec=2700 --property=TimeoutStopSec=120 --property=KillMode=mixed'
            ' /usr/bin/python3 '+dest+'/rq3_runner.py run --run-id '+mid])

    async def status(self,assignment):
        checked_assignment(assignment);mid=assignment['run_id'];dest=remote(mid)
        raw=await self.call([self.ssh,*OPTIONS,TARGET,'python3 '+dest+'/rq3_runner.py status --run-id '+mid])
        require(len(raw)<16384,'Remote status too large')
        status=json.loads(raw)
        require(isinstance(status,dict) and status.get('schema')=='shadowrun.rq3.remote-status.v1'
                and status.get('run_id')==mid and status.get('assignment_digest')==hashlib.sha256(canonical(assignment).encode()).hexdigest()
                and status.get('phase') in ('preparing','ready','finished','review'),'Remote status binding mismatch')
        return status

    async def download(self,mid):
        dest=remote(mid)
        results=self.root/'Results';results.mkdir(exist_ok=True)
        path=results/('shadowrun-rq3-server-'+mid+'.tar.gz')
        part=path.with_suffix('.part')
        await self.call([self.scp,*OPTIONS,TARGET+':'+dest+'/report.tar.gz',str(part)],timeout=180)
        os.replace(part,path)
        return path

    async def stop(self,mid):
        dest=remote(mid)
        # First stop the exact controller so it cannot start a game afterwards.
        # Its child gets SIGTERM and runs RD2 cleanup. Then target only its game.
        await self.call([self.ssh,*OPTIONS,TARGET,'python3 '+dest+'/rq3_runner.py stop --run-id '+mid],timeout=180)

    async def diagnostic(self,mid):
        remote(mid)
        raw=await self.call([self.ssh,*OPTIONS,TARGET,
            'journalctl -u shadowrun-rq3-controller-'+mid+'.service --no-pager -n 40 -o cat'])
        return raw[-32768:]
