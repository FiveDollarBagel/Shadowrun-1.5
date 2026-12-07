"""Root-owned RQ4 worker. Validated diagnostic roster only; fixed code/paths.

Independent leases allow two games; release requires verified cleanup and results.
The Discord user cannot supply a command, executable, port, filesystem path,
environment variable, service name, or admission credential.
"""
import hashlib
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import tarfile
import subprocess
import sys
import time
from live_bridge import checked_assignment, inspection_reason, report_verdict
from host_slots import assert_slot_free
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"payload"))
import slot_config
from account_links import read_authoritative, make_snapshot
from account_envelope import SCHEMA, checked_envelope, make_envelope, verify_envelope
from queue_core import canonical,require
from ssh_bridge import PAYLOAD_NAMES,remote

ROOT=Path('/opt/shadowrun-ranked-live')
BUS=Path('/var/lib/shadowrun-ranked-live')
PRIVATE=BUS/'private'


def read_request(path,uid,include_links=False,include_settings=False):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_size<=8192,'Invalid request file')
        raw=f.read(8193)
    require(len(raw)<=8192,'Request too large')
    value=json.loads(raw)
    if include_settings:
        import queue_request
        if isinstance(value,dict) and value.get('schema')==queue_request.SCHEMA:return queue_request.checked(value)
        # Historical already-consumed requests remain readable after upgrade.
        a,links=checked_envelope(value);return a,links,None
    if include_links:
        if isinstance(value,dict) and value.get('schema')==SCHEMA:return checked_envelope(value)
        return checked_assignment(value),None
    return checked_assignment(value)


def check_stop(path,uid,mid):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_size<128,'Invalid stop request')
        require(json.loads(f.read(128))=={'run_id':mid},'Wrong stop request')


def allowed(a,ids):
    checked_assignment(a)
    require({p['player_id_hex'] for p in a['roster']['players']}==set(ids),'Account is outside the installed diagnostic roster')


def write_json(path,obj,gid=None):
    tmp=path.with_name(path.name+'.tmp')
    with tmp.open('w',encoding='utf-8') as f:
        f.write(canonical(obj));f.flush();os.fsync(f.fileno())
    os.chmod(tmp,0o640 if gid is not None else 0o600)
    if gid is not None:os.chown(tmp,0,gid)
    os.replace(tmp,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def command(args,timeout=30):
    r=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout)
    # These fixed local commands never contain/read the Discord token. Preserve
    # bounded stderr so a failed preflight/start is diagnosable from the report.
    require(r.returncode==0,'Local controller command failed: '+Path(args[0]).name+': '+r.stderr.decode('utf-8','replace')[-2000:])
    return r.stdout


def stage_and_start(a,slot):
    slot_config.checked(slot,a["run_id"])
    assert_slot_free(slot,a["run_id"])
    mid=a['run_id'];dest=Path(remote(mid));dest.mkdir(mode=0o700)
    names=PAYLOAD_NAMES+['shared_assets.py','slot_config.py','map_catalog.py']
    series=slot.get('match_settings',{}).get('series',{}).get('root')==mid
    if series:names.append('series_session.py')
    for name in names:shutil.copyfile(ROOT/'payload'/name,dest/name)
    if series:
        helper = 'series_map_identity.py'
        shutil.copyfile(ROOT/'Source'/helper, dest/helper)
        names.append(helper)
    (dest/'assignment.json').write_text(canonical(a));(dest/'roster.json').write_text(canonical(a['roster']))
    write_json(dest/'slot.json',slot)
    names+=['assignment.json','roster.json','slot.json']
    write_json(dest/'RQ3-PAYLOAD.json',{n:hashlib.sha256((dest/n).read_bytes()).hexdigest() for n in names})
    command([sys.executable,str(dest/'rq3_runner.py'),'check','--run-id',mid])
    command(['systemd-run','--quiet','--collect','--unit=shadowrun-rq3-controller-'+mid,
             '--property=Type=exec','--property=RuntimeMaxSec='+('11700' if series else '4500'),'--property=TimeoutStopSec=120',
             '--property=KillMode=mixed',sys.executable,str(dest/'rq3_runner.py'),'run','--run-id',mid])


class Worker:
    def __init__(self,bus=BUS,uid=None,gid=None,ids=None,expected_links=None,automatic_accounts=False,max_active=2):
        self.bus=Path(bus);self.private=self.bus/'private'
        self.uid=uid;self.gid=gid;self.ids=ids
        self.expected_links=expected_links
        self.automatic_accounts=automatic_accounts
        self.max_active=max_active
        self.identity_ok=None
        self.review_retry = {}
    def response(self,a,phase,detail=None,**extra):
        write_json(self.bus/'responses'/(a['run_id']+'.json'),
            {'schema':'shadowrun.rq3.remote-status.v1','run_id':a['run_id'],'phase':phase,
             'assignment_digest':hashlib.sha256(canonical(a).encode()).hexdigest(),
             'updated':time.time(),'detail':detail,**extra},self.gid)
    def inspection(self, assignment, stage, exc):
        fallback = 'Rating validation needs inspection' if stage == 'rating' else 'Result validation needs inspection'
        reason = inspection_reason(exc, fallback)
        mid = assignment['run_id']
        path = self.private / (mid + '.inspection')
        old = json.loads(path.read_text()) if path.exists() else {}
        evidence = {'run_id': mid, 'stage': stage, 'reason': reason, 'error_type': type(exc).__name__}
        frame = exc.__traceback__
        while frame:
            origin = Path(frame.tb_frame.f_code.co_filename)
            if origin.parent == Path(__file__).parent and origin.name != 'queue_core.py':
                evidence['check'] = f'{origin.stem}:{frame.tb_lineno}'
            frame = frame.tb_next
        if any(old.get(key) != value for key, value in evidence.items()) or old.get('check') != evidence.get('check'):
            write_json(path, {**evidence, 'recorded_at': time.time()})
        self.response(assignment, 'review', reason, inspection_reason=reason)
        # An unchanged held report can be expensive to check every worker poll.
        # Always reconsider it within 30 seconds and immediately on restart.
        now = time.monotonic()
        self.review_retry = {key: deadline for key, deadline in self.review_retry.items() if deadline > now}
        self.review_retry[mid] = now + 30
    def released(self,a):
        marker=self.private/(a['run_id']+'.released')
        if not marker.exists():return False
        require(not marker.is_symlink() and marker.stat().st_size<4096,'Invalid release record')
        proof=json.loads(marker.read_text())
        target=self.bus/'responses'/(a['run_id']+'.tar.gz')
        require(proof.get('run_id')==a['run_id'] and
                proof.get('assignment_digest')==hashlib.sha256(canonical(a).encode()).hexdigest()
                and target.is_file() and not target.is_symlink() and target.stat().st_size<=64*1024*1024
                and proof.get('archive_sha256')==hashlib.sha256(target.read_bytes()).hexdigest(),
                'Completed run proof changed; slot remains blocked')
        return True
    def review_closed(self,a):
        marker=self.private/(a['run_id']+'.review-closed')
        if not marker.exists():return False
        require(not marker.is_symlink() and marker.stat().st_uid==0 and marker.stat().st_size<4096,'Invalid review closure')
        proof=json.loads(marker.read_text())
        archive=self.bus/'responses'/(a['run_id']+'.tar.gz')
        require(proof.get('schema')=='shadowrun.rq8a.review-closure.v1'
                and proof.get('run_id')==a['run_id'] and proof.get('rank_updates') is False
                and proof.get('assignment_digest')==hashlib.sha256(canonical(a).encode()).hexdigest()
                and archive.is_file() and not archive.is_symlink() and archive.stat().st_size<=64*1024*1024
                and proof.get('archive_sha256')==hashlib.sha256(archive.read_bytes()).hexdigest(),
                'Review closure proof changed; slot remains blocked')
        return True
    def choose_slot(self,a):
        occupied=set();live=[]
        for record in self.private.glob('*.json'):
            require((self.private/(record.stem+'.lease')).is_file(),'Assignment is missing its slot lease')
        for path in self.private.glob('*.lease'):
            mid=path.stem;slot=slot_config.load(path,mid)
            record=self.private/(mid+'.json')
            old=checked_assignment(json.loads(record.read_text())) if record.exists() else None
            if old and (self.released(old) or self.review_closed(old) or __import__('cancel_worker').cancelled(self,old)):continue
            occupied.add(slot['slot'])
            if old:live.append(old)
        require(len(occupied)<self.max_active,'Active match capacity reached')
        ids={p['player_id_hex'] for p in a['roster']['players']}
        require(not any(ids&{p['player_id_hex'] for p in old['roster']['players']} or old['owner_tag']==a['owner_tag'] for old in live),
                'Player or native identity already belongs to an unresolved match')
        # Alternating successful allocations exercises both ports with two testers.
        first=len(list(self.private.glob('*.lease')))%len(slot_config.PAIRS)
        for index in (first,1-first):
            if index not in occupied:return slot_config.make(a['run_id'],index)
        raise ValueError('All server slots are occupied or awaiting inspection')
    def accept(self,path):
        if self.automatic_accounts:
            a,links,settings=read_request(path,self.uid,include_settings=True)
        else:
            a=read_request(path,self.uid);allowed(a,self.ids);links=None;settings=None
        mid=a['run_id']
        if __import__('cancel_worker').blocked(self,a):return
        require(path.name==mid+'.json','Request filename mismatch')
        record=self.private/(mid+'.json')
        if record.exists():
            require(json.loads(record.read_text())==a,'Consumed assignment changed')
            previous=slot_config.load(self.private/(mid+'.lease'),mid)
            if 'match_settings' in previous:require(settings==previous['match_settings'],'Consumed map selection changed')
            return # Restart/repeated queue event can never relaunch.
        if (self.private/(mid+'.lease')).exists():
            self.response(a,'review','Interrupted allocation retained; no relaunch was issued')
            return
        denied=self.private/(mid+'.denied')
        if denied.exists():
            self.response(a,'launch_denied','Allocation was refused; no automatic retry was issued')
            return
        if self.automatic_accounts or self.expected_links is not None:
            try:
                authoritative=read_authoritative(None if self.automatic_accounts else self.expected_links)
                if self.automatic_accounts:verify_envelope(a,links,authoritative)
                else:
                    require(authoritative==self.expected_links,'Pilot accounts are not all linked')
                    allowed(a,authoritative.values())
            except Exception:
                write_json(denied,{'run_id':mid,'reason':'identity_verification_failed'})
                self.response(a,'launch_denied','Account verification failed before launch; no server was started. Collect the report.')
                print('RQ7 account verification refused a new start; no automatic retry.',flush=True)
                return
        try:
            import map_catalog
            map_catalog.settings(settings)
            if 'series' in settings:
                from series_score import prefix
                plan = settings['series']
                if plan['leg'] > 1:
                    require(not (self.private/(plan['root']+'.single-series')).exists(),'This series already owns its server')
                    previous = map_catalog.leg_id(plan['root'], plan['leg'] - 1)
                    receipt = self.private / 'series' / plan['root'] / f"{plan['leg'] - 1}.json"
                    if (receipt.is_file() and (self.private / (previous + '.json')).is_file()
                            and not (self.private / (previous + '.released')).exists()
                            and not (self.private / (previous + '.cancelled')).exists()
                            and not (self.private / (previous + '.review-closed')).exists()):
                        self.response(a, 'preparing', 'Waiting for the previous map to finish server cleanup')
                        return
                prefix(self.private,a,settings,links)
            for old in self.private.glob('*.lease'):
                prior=slot_config.load(old,old.stem)
                require(prior.get('match_settings',{}).get('code')!=settings['code'],'Match number already registered')
            slot=self.choose_slot(a)
            slot=slot_config.make(mid,slot['slot'],settings)
        except (ValueError,OSError,KeyError,TypeError):
            write_json(denied,{'run_id':mid,'assignment_digest':hashlib.sha256(canonical(a).encode()).hexdigest()})
            self.response(a,'launch_denied','No safe server slot is available; keep state for inspection')
            return
        if self.automatic_accounts:write_json(self.private/(mid+'.accounts'),make_envelope(a,links))
        write_json(self.private/(mid+'.lease'),slot)
        if settings and settings.get('series',{}).get('root') == mid:
            write_json(self.private/(mid+'.single-series'),{'run_id':mid})
        # Persist consumed launch BEFORE any staging/systemd side effect.
        with record.open('x',encoding='utf-8') as f:f.write(canonical(a));f.flush();os.fsync(f.fileno())
        fd=os.open(self.private,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
        self.response(a,'preparing')
        try:stage_and_start(a,slot)
        except Exception as exc:
            self.response(a,'review','Preparation/start failed: '+type(exc).__name__+'; no retry was issued')
            print('RQ4 start stage failed for '+mid+': '+type(exc).__name__+': '+str(exc),flush=True)
    def poll(self,a):
        mid=a['run_id'];dest=Path(remote(mid))
        if self.released(a) or self.review_closed(a) or __import__('cancel_worker').blocked(self,a):return
        slot=slot_config.load(self.private/(mid+'.lease'),mid)
        if (self.bus/'requests'/(mid+'.stop')).is_file() and not (self.private/(mid+'.stopped')).exists():
            check_stop(self.bus/'requests'/(mid+'.stop'),self.uid,mid)
            command([sys.executable,str(dest/'rq3_runner.py'),'stop','--run-id',mid],timeout=180)
            (self.private/(mid+'.stopped')).touch()
        path=dest/'RQ3-STATUS.json'
        if not path.exists():
            record=self.private/(mid+'.json')
            if record.exists() and time.time()-record.stat().st_mtime>120:
                p=subprocess.run(['systemctl','is-active','shadowrun-rq3-controller-'+mid+'.service'],capture_output=True,timeout=10)
                if p.returncode:self.response(a,'review','No controller status appeared and the controller is not active; no relaunch was issued.')
            return
        require(not path.is_symlink() and path.stat().st_size<16384,'Invalid controller status')
        status=json.loads(path.read_text())
        require(status.get('run_id')==mid and status.get('assignment_digest')==hashlib.sha256(canonical(a).encode()).hexdigest(),'Controller binding mismatch')
        phase=status['phase'];require(phase in ('preparing','ready','in_progress','match_complete','finished','review'),'Invalid controller phase')
        witness=dest/'RANKED-NATIVE-START.json'
        seen=witness.is_file() and not witness.is_symlink() and witness.stat().st_size<1024 and json.loads(witness.read_bytes())=={'run_id':mid,'assignment_digest':status['assignment_digest']}
        if seen or phase in ('in_progress','match_complete'):
            started=self.bus/'responses'/(mid+'.started.json')
            if not started.exists():
                write_json(started,{'run_id':mid,'assignment_digest':status['assignment_digest']},self.gid)
        if phase in ('preparing','ready','in_progress','match_complete'):
            p=subprocess.run(['systemctl','is-active','shadowrun-rq3-controller-'+mid+'.service'],capture_output=True,timeout=10)
            if p.returncode:phase='review'
        if phase=='finished':
            if self.review_retry.get(mid, 0) > time.monotonic():
                return
            self.review_retry.pop(mid, None)
            src=dest/'report.tar.gz';target=self.bus/'responses'/(mid+'.tar.gz')
            if not target.exists():
                if not src.is_file() or src.is_symlink():
                    self.inspection(a, 'archive', ValueError('Report file is missing or invalid'))
                    return
                if src.stat().st_size > 64 * 1024 * 1024:
                    self.inspection(a, 'archive', ValueError('Compressed report exceeds 64 MiB'))
                    return
                tmp=target.with_suffix('.tmp');shutil.copyfile(src,tmp)
                with tmp.open('rb') as f:os.fsync(f.fileno())
                os.chmod(tmp,0o640);os.chown(tmp,0,self.gid);os.replace(tmp,target)
            try:verdict=report_verdict(target,a,shared_resources=True,expected_slot=slot)
            except (ValueError, OSError, EOFError, KeyError, TypeError, AttributeError, tarfile.TarError) as exc:
                self.inspection(a, 'report', exc)
                return
            try:assert_slot_free(slot,mid)
            except (ValueError,OSError,subprocess.TimeoutExpired):
                self.response(a,'closing','Result saved; waiting for processes and ports to be released')
                return
            # Publish the finished response durably BEFORE the release marker.
            # After a crash, no marker causes revalidation; a marker can never
            # leave the bot stuck with a missing finished response.
            import live_awards
            try:award=live_awards.commit(self.bus,a,verdict)
            except (ValueError, OSError, KeyError, TypeError) as exc:
                self.inspection(a, 'rating', exc)
                return
            write_json(self.bus/'responses'/(mid+'.award.json'),award,self.gid)
            self.publish_ratings()
            self.response(a,'finished')
            write_json(self.private/(mid+'.released'),{'run_id':mid,
                'assignment_digest':hashlib.sha256(canonical(a).encode()).hexdigest(),
                'archive_sha256':verdict['archive_sha256'],'released_at':time.time()})
            return
        live=dest/'SERIES-PROGRESS.json'
        if phase in ('ready','in_progress','match_complete') and (self.private/(mid+'.single-series')).is_file() and live.is_file():
            require(not live.is_symlink() and live.stat().st_size<=2048,'Invalid BO3 progress file')
            p=json.loads(live.read_bytes())
            require(p['run_id']==mid and 1<=p['leg']<=3 and 0<=p['started']<=p['leg']
                    and p['stage'] in ('ready','playing','rotating','finished','review'),'Wrong BO3 progress')
            if p['started']>0:phase='in_progress'
            self.response(a,phase,series_progress=p)
        else:
            self.response(a,phase)
    def refresh_links(self):
        if self.expected_links is None and not self.automatic_accounts:return  # Offline unit tests only; main always supplies these.
        target=self.bus/'responses/account-links.json'
        try:
            links=read_authoritative(None if self.automatic_accounts else self.expected_links)
            if self.automatic_accounts and getattr(self,'_legacy_elo_links',None)!=links:
                from ranked_legacy_seeds import apply_verified_links
                apply_verified_links(self.private/'elo.sqlite3',links)
                from duos_baseline import sync
                sync(self.private/'elo-2v2.sqlite3', self.private/'elo.sqlite3', links)
                self.publish_ratings()
                self._legacy_elo_links=links.copy()
            write_json(target,make_snapshot(links,None if self.automatic_accounts else self.expected_links),self.gid)
            ok=True
        except Exception:
            target.unlink(missing_ok=True)
            ok=False
        if ok!=self.identity_ok:
            print('RQ7 account lookup '+('healthy.' if ok else 'unavailable; new joins/starts blocked; cleanup continues.'),flush=True)
        self.identity_ok=ok
    def publish_ratings(self):
        import live_awards
        from duos_ratings import snapshot
        write_json(self.bus/'responses/ratings-2v2.json',snapshot(self.bus),self.gid)
        write_json(self.bus/'responses/ratings.json',{'schema':'shadowrun.rl1.ratings.v1',
                   'updated':time.time(),'ratings':live_awards.balances(self.bus)},self.gid)
    def cycle(self):
        __import__('cancel_worker').cycle(self)
        self.refresh_links()
        self.publish_ratings()
        write_json(self.bus/'responses/health.json',{'version':'RQ4','updated':time.time(),'live_capacity':self.max_active,'diagnostic_only':False,'live_elo':True},self.gid)
        for path in sorted((self.bus/'requests').glob('*.json')):
            try:self.accept(path)
            except Exception as exc:print('RQ4 request refused: '+type(exc).__name__,flush=True)
        for path in sorted(self.private.glob('*.json')):
            try:self.poll(checked_assignment(json.loads(path.read_text())))
            except Exception as exc:print('RQ4 status pending: '+type(exc).__name__,flush=True)


def main():
    os.umask(0o077);require(os.geteuid()==0,'Local worker requires root')
    account=pwd.getpwnam('shadowrun-queue')
    config=json.loads(Path('/etc/shadowrun-ranked-live/config.json').read_text())
    require(config['queue_size']==8 and config.get('account_source')=='launcher_auth'
            and config.get('max_active_matches')==2 and config.get('pilot_only') is False,'RL1 requires automatic accounts, eight players and two slots')
    with (PRIVATE/'worker.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        worker=Worker(uid=account.pw_uid,gid=account.pw_gid,automatic_accounts=True,max_active=2)
        while True:worker.cycle();time.sleep(5)


if __name__=='__main__':main()
