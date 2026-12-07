"""RCM1 root worker cancellation, scoped to one immutable match identity."""
import hashlib,json,os,re,stat,subprocess,time
from pathlib import Path
from queue_core import require,canonical
from cancel_match import checked

def fingerprint(value):return hashlib.sha256(canonical(value).encode()).hexdigest()

def read_request(path,uid):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_size<=8192,'Invalid cancellation request file')
        value=checked(json.loads(f.read(8193)))
    require(path.name==value['assignment']['run_id']+'.cancel','Cancellation filename mismatch')
    return value

def reserve(ledger_path,value):
    from ranked_ladders import select
    ledger,filename=select(value['assignment'])
    db=ledger.connect(Path(ledger_path).parent/filename);mid=value['assignment']['run_id']
    try:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS rcm1_cancellations(match_id TEXT PRIMARY KEY,request TEXT NOT NULL)')
        if db.execute('SELECT 1 FROM matches WHERE match_id=? OR delivery_id=?',(mid,mid)).fetchone():
            db.execute('ROLLBACK');return False
        old=db.execute('SELECT request FROM rcm1_cancellations WHERE match_id=?',(mid,)).fetchone()
        require(old is None or old[0]==canonical(value),'Cancellation binding changed')
        db.execute('INSERT OR IGNORE INTO rcm1_cancellations VALUES(?,?)',(mid,canonical(value)))
        db.execute('COMMIT');return True
    except BaseException:
        if db.in_transaction:db.execute('ROLLBACK')
        raise
    finally:db.close()

def blocked(worker,a):
    from ranked_ladders import select
    ledger,filename=select(a)
    db=ledger.connect(worker.private/filename)
    try:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rcm1_cancellations'").fetchone():return False
        r=db.execute('SELECT request FROM rcm1_cancellations WHERE match_id=?',(a['run_id'],)).fetchone()
        if r:require(checked(json.loads(r[0]))['assignment']==a,'Cancelled assignment changed')
        return bool(r)
    finally:db.close()

def cancelled(worker,a):
    path=worker.private/(a['run_id']+'.cancelled')
    if not path.exists():return False
    require(not path.is_symlink() and path.stat().st_uid==0 and path.stat().st_size<=8192,'Invalid cancellation closure')
    r=json.loads(path.read_text())
    require(r.get('run_id')==a['run_id'] and r.get('assignment_digest')==fingerprint(a) and r.get('cleanup_verified') is True and r.get('rank_updates') is False and blocked(worker,a),'Cancellation closure mismatch')
    return True

def stop_exact(mid,slot):
    require(re.fullmatch('[0-9a-f]{32}',mid),'Invalid match ID')
    # Stop the launcher/controller before the game; no all-Wine kill or public unit.
    for unit in ('shadowrun-rq3-controller-'+mid+'.service','shadowrun-ri3-'+mid+'.service'):
        subprocess.run(['systemctl','stop',unit],capture_output=True,timeout=150)
        p=subprocess.run(['systemctl','show',unit,'-p','LoadState','-p','ActiveState'],capture_output=True,text=True,timeout=15)
        state=dict(x.split('=',1) for x in p.stdout.splitlines() if '=' in x)
        require(p.returncode==0 or (state.get('LoadState')=='not-found' and state.get('ActiveState')=='inactive'),'Cannot confirm selected match shutdown')
        require(state.get('LoadState')=='not-found' or state.get('ActiveState') in ('inactive','failed'),'Selected match is still stopping')
        group=Path('/sys/fs/cgroup/system.slice')/unit
        for p in [group/'cgroup.procs',*group.glob('**/cgroup.procs')]:
            try:require(not p.read_text().strip(),'Selected match still has live processes')
            except FileNotFoundError:pass
    if slot:
        from host_slots import assert_slot_free
        assert_slot_free(slot,mid)

def process(worker,path,stop=stop_exact):
    from host_worker import write_json
    import slot_config
    value=read_request(path,worker.uid);a=value['assignment'];mid=a['run_id']
    response=worker.bus/'responses'/(mid+'.cancel-result.json')
    result=dict(schema='shadowrun.rcm1.result.v1',run_id=mid,request_sha256=fingerprint(value),assignment_digest=fingerprint(a),rank_updates=False)
    if response.exists():
        require(not response.is_symlink() and response.stat().st_size<=8192,'Invalid cancellation response')
        old=json.loads(response.read_text());require(old.get('request_sha256')==fingerprint(value),'Cancellation request changed')
        if old.get('state') in ('cancelled','refused'):return
    record=worker.private/(mid+'.json')
    if record.exists():require(json.loads(record.read_text())==a,'Registered cancellation assignment differs')
    incoming=worker.bus/'requests'/(mid+'.json')
    if incoming.exists():
        from host_worker import read_request as launch_request
        require(launch_request(incoming,worker.uid,include_settings=True)[0]==a,'Pending launch assignment differs')
    if not reserve(worker.private/'elo.sqlite3',value):
        result.update(state='refused',cleanup_verified=False,detail='Cancellation refused: Elo is already recorded. The result and ratings were preserved.')
        write_json(response,result,worker.gid);return
    result.update(state='cancelling',cleanup_verified=False,detail='Cancellation accepted; stopping only this match. No Elo will be awarded.')
    write_json(response,result,worker.gid)
    lease=worker.private/(mid+'.lease')
    slot=slot_config.load(lease,mid) if lease.exists() else None
    # The worker never starts a controller before storing its lease and assignment.
    stop(mid,slot)
    result.update(state='cancelled',cleanup_verified=True,detail='Match cancelled. No Elo awarded. All players can queue again.',finished_utc=time.time())
    # A crash between these writes rechecks shutdown; no player is released early.
    write_json(worker.private/(mid+'.cancelled'),result)
    write_json(response,result,worker.gid)

def cycle(worker):
    for path in sorted((worker.bus/'requests').glob('*.cancel')):
        try:process(worker,path)
        except Exception as exc:print('RCM1 cancellation pending '+path.stem+': '+type(exc).__name__+': '+str(exc),flush=True)
