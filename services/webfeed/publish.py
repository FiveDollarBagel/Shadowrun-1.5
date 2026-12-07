"""Single generation for the two public documents. The existing restricted SSH key carries it."""
import datetime as dt
import fcntl
import gzip
import hashlib
import io
import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from feed import STATE, LEDGER, QUEUE, AWARDS, SCHEMA, atomic, dump, require
from projection import build, LADDER, HISTORY

DOMAIN='downloads.example.invalid'
WEB_IP='192.0.2.20'
ACTOR='sr-feed-inbox'
PUBLIC=Path('/srv/shadowrun-test-downloads/public/ranked/v1')
DELIVERY=Path('/var/lib/shadowrun-ranked-live-delivery')
DUOS=LEDGER.with_name('elo-2v2.sqlite3')
FILES=('leaderboard.json','matches.json')
SCHEMAS=(LADDER,HISTORY)
MAX_WIRE=128*1024*1024
MAX_JSON=512*1024*1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def lock(path, directory=False):
    fd=os.open(path,os.O_DIRECTORY if directory else os.O_CREAT|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def prepare(state=None):
    if state is None:
        state=STATE
    docs=build(LEDGER,DUOS,QUEUE,AWARDS,state,DELIVERY)
    revision=sha(dump([sha(dump(doc)) for doc in docs]))
    saved=state/'pending-pair.json'
    old=json.loads(saved.read_bytes()) if saved.exists() else {}
    if old.get('revision')==revision:
        stamp=old['updatedAt']
    else:
        now=dt.datetime.now(dt.timezone.utc)
        if old:
            now=max(now,dt.datetime.fromisoformat(old['updatedAt'])+dt.timedelta(microseconds=1))
        stamp=now.isoformat(timespec='microseconds')
        atomic(saved,dump(dict(revision=revision,updatedAt=stamp)))
    output={name:dict(doc,revision=revision,updatedAt=stamp) for name,doc in zip(FILES,docs)}
    for name in FILES:
        data=dump(output[name])
        path=state/name
        if not path.exists() or path.read_bytes()!=data:
            atomic(path,data)
    if DUOS.is_file() and not (state/'duos-present').exists():
        atomic(state/'duos-present',b'1')
    return output


def https(name,rev):
    url='https://'+DOMAIN+'/ranked/v1/'+name+'?rev='+rev
    return subprocess.check_output(['curl','--silent','--show-error','--fail','--max-time','90',url],timeout=95)


def verify(docs):
    for name in FILES:
        actual=https(name,docs[name]['revision'])
        require(sha(actual)==sha(dump(docs[name])),'Public HTTPS verification failed for '+name)


def sync(force=False):
    with lock(STATE/'publisher.lock'):
        docs=prepare()
        rev=docs[FILES[0]]['revision']
        marker=STATE/'published-pair'
        if not force and marker.is_file() and marker.read_text()==rev:
            return
        raw=dump(docs)
        require(len(raw)<=MAX_JSON,'Increase the configured feed capacity before publishing this history')
        wire=gzip.compress(raw,compresslevel=3,mtime=0)
        require(len(wire)<=MAX_WIRE,'Compressed feed exceeds transfer capacity')
        p=subprocess.run(['ssh','-T','-F','/dev/null','-o','BatchMode=yes','-o','IdentitiesOnly=yes',
             '-o','ConnectTimeout=15','-o','StrictHostKeyChecking=yes','-o','HostKeyAlgorithms=ssh-ed25519',
             '-o','UserKnownHostsFile='+str(STATE/'known_hosts'),'-o','GlobalKnownHostsFile=/dev/null',
             '-i',str(STATE/'publisher'),ACTOR+'@'+WEB_IP],input=wire,stdout=subprocess.PIPE,check=True,timeout=180)
        require(p.stdout.decode().strip()==rev,'Receiver did not confirm this generation')
        verify(docs)
        atomic(marker,rev.encode())
        print('Published both ranked feeds.',flush=True)


def validate_pair(docs):
    require(set(docs)==set(FILES),'Expected both documents')
    hashes=[]
    for name,schema in zip(FILES,SCHEMAS):
        doc=docs[name]
        keys=('players','duos') if name==FILES[0] else ('matches',)
        require(set(doc)=={'schema','revision','updatedAt',*keys} and doc['schema']==schema and
                all(isinstance(doc[k],list) for k in keys),'Invalid public document '+name)
        hashes.append(sha(dump({k:v for k,v in doc.items() if k not in ('revision','updatedAt')})))
    rev=sha(dump(hashes))
    stamp=docs[FILES[0]]['updatedAt']
    require(all(d['revision']==rev and d['updatedAt']==stamp for d in docs.values()),'Generation mismatch')
    require(dt.datetime.fromisoformat(stamp).tzinfo is not None,'Expected timezone')
    return rev,stamp


def link_replace(target,path):
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        stage=Path(folder)/'link'
        stage.symlink_to(target)
        os.replace(stage,path)


def receive_bytes(data,public):
    require(len(data)<=MAX_WIRE,'Feed exceeds receiver capacity')
    with lock(public,directory=True):
        current=public/'.feed-current'
        if not data.startswith(b'\x1f\x8b'):
            # Old ranked publisher may still run between installing the receiver and the sender.
            require(not current.is_symlink(),'Combined feed retired after split publication')
            doc=json.loads(data)
            require(set(doc)=={'schema','players','matches','updatedAt'} and doc['schema']==SCHEMA
                    and all(isinstance(doc[k],list) for k in ('players','matches')),'Invalid old feed')
            stamp=dt.datetime.fromisoformat(doc['updatedAt'])
            require(stamp.tzinfo is not None,'Invalid old timestamp')
            path=public/FILES[0]
            if path.exists() and path.read_bytes()!=data:
                require(stamp>dt.datetime.fromisoformat(json.loads(path.read_bytes())['updatedAt']),'Stale combined feed')
            atomic(path,data,0o644)
            return sha(data)
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as zipped:
            raw=zipped.read(MAX_JSON+1)
        require(len(raw)<=MAX_JSON,'Public documents exceed capacity')
        docs=json.loads(raw)
        rev,stamp=validate_pair(docs)
        existing=(current if current.is_symlink() else public)/FILES[0]
        if existing.is_file():
            old=json.loads(existing.read_bytes())
            if old.get('revision')!=rev or old.get('updatedAt')!=stamp:
                require(dt.datetime.fromisoformat(stamp)>dt.datetime.fromisoformat(old['updatedAt']),'Stale generation')
        # Include the publication time in the directory key in case the content reverts A -> B -> A.
        generation='.feed-'+sha((rev+stamp).encode())
        folder=public/generation
        if not folder.exists():
            with tempfile.TemporaryDirectory(dir=public) as tmp:
                stage=Path(tmp)/'pair'
                stage.mkdir()
                stage.chmod(0o755)
                for name in FILES:
                    atomic(stage/name,dump(docs[name]),0o644)
                os.replace(stage,folder)
        previous=os.readlink(current) if current.is_symlink() else None
        link_replace(generation,current)
        for name in reversed(FILES):
            path=public/name
            target='.feed-current/'+name
            if not path.is_symlink() or os.readlink(path)!=target:
                link_replace(target,path)
        fd=os.open(public,os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        for older in public.glob('.feed-*'):
            if older.name in (generation,previous) or not re.fullmatch(r'\.feed-[a-f0-9]{64}',older.name):
                continue
            if not older.is_symlink() and older.is_dir() and {p.name for p in older.iterdir()}==set(FILES):
                for name in FILES:
                    (older/name).unlink()
                older.rmdir()
        return rev


def receive():
    require(os.geteuid()==pwd.getpwnam(ACTOR).pw_uid and not os.environ.get('SSH_ORIGINAL_COMMAND'),'Wrong receiver context')
    print(receive_bytes(sys.stdin.buffer.read(MAX_WIRE+1),PUBLIC))


def check():
    with lock(STATE/'publisher.lock'):
        docs={name:json.loads((STATE/name).read_bytes()) for name in FILES}
        rev,_=validate_pair(docs)
        require((STATE/'published-pair').read_text()==rev,'Generation is awaiting upload')
        verify(docs)
        games=docs[FILES[1]]['matches']
        known=sum(bool(p['racesPlayed']) for m in games for g in m['maps'] for p in g['players'])
        latest=next((m for m in games if m['eloAwarded'] and m['maps']),None)
        if latest:
            game=latest['maps'][-1]
            count=sum(bool(p['racesPlayed']) for p in game['players'])
            print(f"Latest rated match {latest.get('number')}, final map {game['map']}: named race for {count}/{len(game['players'])} players.")
        print(f"Verified both public files. {len(docs[FILES[0]]['players'])} team ladder players, {len(docs[FILES[0]]['duos'])} duos ladder players, {len(games)} historical matches. {known} player-map records have named race evidence.")
