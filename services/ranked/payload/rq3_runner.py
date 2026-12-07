"""One detached RQ3 controller, using the unchanged RD2 game controller."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent


def require(value,message):
    if not value: raise RuntimeError(message)


def validate_folder(mid):
    require(re.fullmatch('[0-9a-f]{32}',mid) is not None,'Invalid run ID')
    require(HERE==Path('/tmp/shadowrun-rq3-kit-'+mid) and not HERE.is_symlink(),'Unexpected run folder')
    require(os.geteuid()==0 and HERE.stat().st_uid==0 and HERE.stat().st_mode&0o077==0,'Expected private root-owned folder')


def check(mid):
    validate_folder(mid)
    manifest=json.loads((HERE/'RQ3-PAYLOAD.json').read_text())
    require(isinstance(manifest,dict) and 20<=len(manifest)<=50,'Invalid payload manifest')
    for name,digest in manifest.items():
        require(re.fullmatch('[A-Za-z0-9_.-]+',name) and name not in ('.','..'),'Invalid payload filename')
        p=HERE/name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size<8*1024*1024,'Invalid payload file')
        require(hashlib.sha256(p.read_bytes()).hexdigest()==digest,'Payload hash mismatch: '+name)
    require({'joinable.py','rq3_runner.py','roster.json','assignment.json','xlive.dll'}<=set(manifest),'Incomplete manifest')
    import match_assignment
    a=match_assignment.checked(json.loads((HERE/'assignment.json').read_text()))
    require(a['run_id']==mid and a['roster']['mode'] in ('ranked','ranked_2v2','ranked_5v5','ranked_6v6','ranked_7v7','ranked_8v8'),'Wrong live ranked assignment')
    require(match_assignment.load(HERE/'roster.json')==a['roster'],'Roster/assignment mismatch')
    if 'slot_config.py' in manifest:
        import slot_config
        require('slot.json' in manifest,'Missing slot assignment')
        slot_config.load(HERE/'slot.json',mid)
    return a


def write_status(mid,phase,digest,**extra):
    obj=dict(schema='shadowrun.rq3.remote-status.v1',run_id=mid,phase=phase,
             assignment_digest=digest,updated=time.time(),**extra)
    tmp=HERE/'RQ3-STATUS.tmp'
    with tmp.open('w',encoding='utf-8') as f:
        json.dump(obj,f);f.flush();os.fsync(f.fileno())
    if phase in ('in_progress','match_complete'):
        marker=HERE/'RANKED-NATIVE-START.json'
        if not marker.exists():
            stage=HERE/'RANKED-NATIVE-START.tmp'
            with stage.open('w') as f:
                json.dump({'run_id':mid,'assignment_digest':digest},f)
                f.flush();os.fsync(f.fileno())
            os.replace(stage,marker)
    os.replace(tmp,HERE/'RQ3-STATUS.json')


def run(mid):
    a=check(mid)
    digest=hashlib.sha256(json.dumps(a,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    # Permanent exclusive marker: even after systemd forgets an exited unit,
    # this exact run can never execute joinable a second time.
    with (HERE/'RQ3-STARTED').open('x') as f:
        f.write(mid);f.flush();os.fsync(f.fileno())
    write_status(mid,'preparing',digest)
    child=None
    try:
        def interrupted(number,frame):
            raise InterruptedError('RQ3 controller stopped')
        for sig in (signal.SIGTERM,signal.SIGHUP,signal.SIGINT):signal.signal(sig,interrupted)
        with (HERE/'controller.log').open('xb') as log:
            child=subprocess.Popen([sys.executable,str(HERE/'joinable.py'),'--run-id',mid,'--output',str(HERE/'report'),'--share-resources'],
                                   stdin=subprocess.PIPE,stdout=log,stderr=subprocess.STDOUT)
            # Keep stdin open without sending Enter; the RD2 controller's own
            # complete-match / 30-minute / 35-minute game limits still apply.
            ready=False
            activity_phase='preparing'
            offset=0
            remainder=b''
            while child.poll() is None:
                with (HERE/'controller.log').open('rb') as reader:
                    reader.seek(offset);chunk=reader.read(65536);offset=reader.tell()
                data=remainder+chunk
                lines=data.split(b'\n');remainder=lines.pop()[-4096:]
                if not ready and any(line.startswith(b'READY: join ') for line in lines):
                    ready=True;activity_phase='ready';write_status(mid,'ready',digest)
                for line in lines:
                    if line==b'RQ8: native match in progress' and ready and activity_phase=='ready':
                        activity_phase='in_progress';write_status(mid,activity_phase,digest)
                    elif line==b'RQ8: native match complete' and ready and activity_phase in ('ready','in_progress'):
                        activity_phase='match_complete';write_status(mid,activity_phase,digest)
                time.sleep(1)
            write_status(mid,'finished' if (HERE/'report.tar.gz').is_file() else 'review',digest,controller_exit=child.returncode)
    except BaseException:
        if child is not None and child.poll() is None:
            child.terminate()
            try:child.wait(timeout=90)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=10)
        write_status(mid,'finished' if (HERE/'report.tar.gz').is_file() else 'review',digest)
        raise
    finally:
        if child is not None and child.stdin is not None:child.stdin.close()


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser();p.add_argument('--run-id',required=True)
    p.add_argument('action',choices=['check','run','status','stop'])
    args=p.parse_args();validate_folder(args.run_id)
    if args.action=='check':check(args.run_id);print('RQ3 payload verified')
    elif args.action=='status':
        path=HERE/'RQ3-STATUS.json'
        require(path.is_file() and not path.is_symlink() and path.stat().st_size<16384,'Status not yet available; do not relaunch')
        data=json.loads(path.read_text())
        if data.get('phase') in ('preparing','ready','in_progress','match_complete'):
            state=subprocess.run(['systemctl','is-active','shadowrun-rq3-controller-'+args.run_id+'.service'],
                                 capture_output=True,timeout=10)
            if state.returncode!=0:data['phase']='review'
        print(json.dumps(data))
    elif args.action=='stop':
        # Stop the controller first so it cannot launch a game after this check.
        subprocess.run(['systemctl','stop','shadowrun-rq3-controller-'+args.run_id+'.service'],
                       capture_output=True,timeout=140)
        state=subprocess.run(['systemctl','show','shadowrun-rq3-controller-'+args.run_id+'.service',
                              '--property=ActiveState','--value'],capture_output=True,timeout=10)
        require(state.returncode==0 and state.stdout.strip() in (b'inactive',b'failed'),
                'Controller shutdown is not confirmed; no further stop actions attempted')
        import lifecycle
        require(lifecycle.stop_test(lifecycle.unit_name(args.run_id)), 'Exact test game did not stop')
        print('Only this RQ3 controller and temporary game stopped')
    else:run(args.run_id)


if __name__=='__main__':main()
