"""RD2: live diagnostic capture -> persistent outbox -> independent receiver ack.
No game shutdown calls, public service mutation, or ranking writes.
"""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
import delivery as d
import observation_intake as storage
import single_match

BASE=Path('/var/lib/shadowrun-ranked-live-delivery')
HERE=Path(__file__).resolve().parent
DEADLINE=60

class ReviewRequired(RuntimeError):
    result_review_required=True


def payload_from(folder):
    folder=storage.private(folder,True)
    events=folder/'ready-observations.jsonl'
    storage.private(events)
    d.require(events.stat().st_size<=64*1024*1024,'Readiness capture too large for diagnostic delivery')
    controller=storage.read(folder/'CONTROLLER-EVIDENCE.json')
    keys=('run_id','assignment','unit','test_pid','test_ticks','assignment_environment_verified','startup_verified','readiness_log')
    archive=storage.private(folder/'scoreboard-capture.tar.gz')
    d.require(archive.stat().st_size<=8*1024*1024,'Archive too large for diagnostic delivery')
    return {'schema':'shadowrun.rd1.delivery.v1','meta':storage.read(folder/'READY-SUMMARY.json'),
            'events':[d.strict_json(x) for x in events.read_bytes().splitlines()],
            'controller':{k:controller[k] for k in keys},
            'archive_b64':base64.b64encode(archive.read_bytes()).decode()}


class Session:
    def __init__(self,run_id,meta=None,base=BASE,clock=time.monotonic,recover=False):
        d.require(bool(re.fullmatch('[0-9a-f]{32}',run_id)),'Invalid delivery run ID')
        self.folder=Path(base)/run_id;self.run_id=run_id;self.clock=clock
        self.process=None;self.lock=None;self.starts=0;self.first_attempt=None
        self.socket_name='receiver-'+secrets.token_hex(8)+'.sock'
        self.sockpath=self.folder/self.socket_name
        self.summary={'version':'RD2','run_id':run_id,'state':'prepared','rank_updates':False,
                      'receiver_acknowledged':False,'persistent_folder':str(self.folder),'receiver_starts':0}
        Path(base).mkdir(mode=0o700,exist_ok=True);storage.private(base,True)
        if not recover:self.folder.mkdir(mode=0o700)
        storage.private(self.folder,True)
        try:
            self.lock=os.open(self.folder/'session.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if recover:
                self.config=storage.read(self.folder/'capability.json')
                d.require(self.config['delivery_id']==run_id and self.config['binding']['run_id']==run_id,'Recovery binding mismatch')
            else:
                d.require(meta['run_id']==run_id and meta['assignment']['run_id']==run_id,'Pre-match binding mismatch')
                d.require('finished_utc' not in meta and not meta.get('events'),'Register before capture completes')
                self.config={'delivery_id':run_id,'key':secrets.token_hex(32),'binding':d.binding({'meta':meta})}
                storage.write(self.folder/'capability.json',self.config,exclusive=True)
                storage.write(self.folder/'PREMATCH-BINDING.json',{'schema':'shadowrun.rd2.binding.v1','binding':self.config['binding'],'rank_updates':False},exclusive=True)
        except BaseException:
            if self.lock is not None:os.close(self.lock);self.lock=None
            raise

    def stop_receiver(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=5)
            # Only this Session's random socket, after its exact child has exited.
            if self.sockpath.exists():self.sockpath.unlink()
            self.process=None

    def ensure_receiver(self):
        if self.process is not None and self.process.poll() is None:return
        self.stop_receiver()
        if self.starts>=3:raise ReviewRequired('Receiver restart limit reached; pending result preserved for recovery')
        self.starts+=1;self.summary['receiver_starts']=self.starts
        with (self.folder/'receiver.log').open('ab') as log:
            self.process=subprocess.Popen([sys.executable,str(HERE/'delivery.py'),'--serve',str(self.folder),'--socket-name',self.socket_name],stdout=log,stderr=subprocess.STDOUT)
        deadline=self.clock()+5
        while self.clock()<deadline:
            if self.process.poll() is not None:raise RuntimeError('Result receiver exited during startup')
            if self.sockpath.exists():return
            time.sleep(.05)
        raise RuntimeError('Result receiver startup timed out')

    def dispatch(self):
        if self.first_attempt is None:self.first_attempt=self.clock()
        if self.clock()-self.first_attempt>=DEADLINE:
            raise ReviewRequired('Delivery not confirmed within 60 seconds; saved outbox retained for recovery')
        self.ensure_receiver()
        try:
            receipt=d.deliver(self.folder/'outbox.sqlite3',self.sockpath,self.config)
        except ValueError as exc:
            with d.database(self.folder/'outbox.sqlite3') as con:
                state=con.execute('SELECT state FROM outbox WHERE delivery_id=?',(self.run_id,)).fetchone()
            if state and state[0]=='blocked':raise ReviewRequired('Receiver rejected the result; evidence retained for review') from exc
            raise
        return receipt

    def __call__(self,folder,run_id):
        d.require(run_id==self.run_id,'Wrong live delivery session')
        try:
            local=single_match.save_result(folder,run_id)
            payload=payload_from(folder)
            d.require(d.binding(payload)==self.config['binding'],'Result differs from pre-match binding')
            d.enqueue(self.folder/'outbox.sqlite3',run_id,payload)
            self.summary['state']='pending_delivery'
            receipt=self.dispatch()
            d.require(receipt['evidence_digest']==local['evidence_digest'] and receipt['native_game_id']==local['native_game_id']
                      and receipt['terminal_score']==local['terminal_score'],'Receiver receipt differs from locally verified final result')
            storage.write(self.folder/'DELIVERY-RECEIPT.json',receipt)
            self.summary.update(state='acknowledged',receiver_acknowledged=True,receipt=receipt)
            return dict(local,receiver_acknowledged=True,delivery_receipt=receipt)
        except ReviewRequired:
            self.summary['state']='review_required';raise
        except (OSError,ValueError,RuntimeError,sqlite3.Error) as exc:
            self.summary['last_error']=type(exc).__name__+': '+str(exc)[:200]
            raise RuntimeError('Result delivery pending: '+self.summary['last_error']) from exc

    def close(self,output=None):
        try:
            self.stop_receiver();self.summary['receiver_stopped']=True
            if output is not None:
                dest=Path(output)/'delivery';dest.mkdir(mode=0o700,exist_ok=False)
                # Explicit allowlist: never copy capability.json or session credentials.
                for name in ('PREMATCH-BINDING.json','DELIVERY-RECEIPT.json','receiver.log'):
                    path=self.folder/name
                    if path.exists():storage.private(path);shutil.copyfile(path,dest/name);os.chmod(dest/name,0o600)
                for name in ('outbox.sqlite3','receiver.sqlite3'):
                    source=self.folder/name
                    if source.exists():
                        storage.private(source)
                        inp=sqlite3.connect('file:'+str(source)+'?mode=ro',uri=True)
                        try:
                            out=sqlite3.connect(dest/name)
                            try:inp.backup(out)
                            finally:out.close()
                        finally:inp.close()
                        os.chmod(dest/name,0o600)
                storage.write(dest/'DELIVERY-SUMMARY.json',self.summary)
        finally:
            if self.lock is not None:os.close(self.lock);self.lock=None


def recover(run_id):
    session=Session(run_id,recover=True)
    output=session.folder/('recovery-'+secrets.token_hex(8));output.mkdir(mode=0o700)
    error=None;receipt=None
    try:
        receipt=session.dispatch()
        storage.write(session.folder/'DELIVERY-RECEIPT.json',receipt)
        session.summary.update(state='acknowledged',receiver_acknowledged=True,receipt=receipt)
        print('RD2: pending diagnostic result acknowledged. No game started; no ranks updated.',flush=True)
    except Exception as exc:
        error=exc;session.summary.update(state='recovery_pending',last_error=type(exc).__name__+': '+str(exc)[:200])
    finally:
        session.close(output)
    temporary=session.folder/('recovery-report-'+secrets.token_hex(8)+'.tar.gz')
    with tarfile.open(temporary,'x:gz') as archive:
        archive.add(output/'delivery',arcname='delivery')
    with temporary.open('rb') as source:os.fsync(source.fileno())
    os.replace(temporary,session.folder/'recovery-report.tar.gz')
    directory=os.open(session.folder,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(directory)
    finally:os.close(directory)
    print('DONE: '+str(session.folder/'recovery-report.tar.gz'),flush=True)
    if error:raise RuntimeError('Recovery not confirmed; evidence retained') from error
    return receipt


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser();parser.add_argument('--recover',required=True)
    args=parser.parse_args();recover(args.recover)
