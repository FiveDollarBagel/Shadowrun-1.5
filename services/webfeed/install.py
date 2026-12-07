"""Stage the split feed alongside the existing publisher. All game-facing edits are atomic."""
import hashlib
import os
import stat
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from feed import atomic, require, ro
import publish

BASE=Path('/opt/shadowrun-ranked-webfeed')
APP=BASE/'split-feed.pyz'
KEYS=Path('/var/lib/shadowrun-webfeed-inbox/.ssh/authorized_keys')
CAPTURE=Path('/opt/shadowrun-ranked-live/payload/ready_capture.py')
UNIT='shadowrun-ranked-split-feed.service'
UNIT_FILE=Path('/etc/systemd/system')/UNIT
LEGACY=('shadowrun-ranked-elo-feed.service','shadowrun-ranked-webfeed.timer')
BEFORE='8158668723ae23dd3802d2c0a903acc047530129152d1ef667abd8f19b20809d'
SERVICE='''[Unit]
Description=Publish ranked leaderboard and historical matches
After=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
ExecStart=/usr/bin/python3 -I /opt/shadowrun-ranked-webfeed/split-feed.pyz watch
Restart=on-failure
RestartSec=15s
Nice=10
IOSchedulingClass=idle
UMask=0077
ProtectSystem=strict
ReadWritePaths=/var/lib/shadowrun-ranked-webfeed /var/lib/shadowrun-ranked-live/private /var/lib/shadowrun-queue-live -/var/lib/shadowrun-ranked-live-delivery
ReadOnlyPaths=/var/lib/shadowrun-ranked-live/private/elo.sqlite3 -/var/lib/shadowrun-ranked-live/private/elo-2v2.sqlite3 /var/lib/shadowrun-queue-live/queue.sqlite3
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
'''


def trusted(path):
    require(path.is_file() and path.resolve()==path and path.stat().st_uid==0
            and not path.stat().st_mode & 0o022,'Unexpected installed file '+str(path))


def write(path,data,mode):
    if path.exists():
        trusted(path)
        if path.read_bytes()==data:
            return
    atomic(path,data,mode)


def app_bytes():
    stage=Path(sys.argv[0]).resolve()
    trusted(stage)
    return stage.read_bytes()


def preflight():
    trusted(BASE/'feed.pyz')
    require(BASE.resolve()==BASE and BASE.stat().st_uid==0 and not BASE.stat().st_mode&0o022,'Wrong feed directory owner')


def web():
    preflight()
    trusted(KEYS)
    old=b'/opt/shadowrun-ranked-webfeed/feed.pyz receive"'
    new=b'/opt/shadowrun-ranked-webfeed/split-feed.pyz receive"'
    raw=KEYS.read_bytes()
    require(b'restrict,command="/usr/bin/python3 -I ' in raw and raw.count(new)+raw.count(old)==1,'Expected the existing restricted feed key')
    write(APP,app_bytes(),0o644)
    write(KEYS,raw.replace(old,new),stat.S_IMODE(KEYS.stat().st_mode))
    print('Downloads receiver ready. The existing feed stays available during installation.')


def ranked():
    preflight()
    for name in ('id.key','publisher','known_hosts'):
        trusted(publish.STATE/name)
    trusted(CAPTURE)
    with zipfile.ZipFile(sys.argv[0]) as z:
        capture=z.read('ready_capture.py')
    existing=CAPTURE.read_bytes()
    require(existing==capture or hashlib.sha256(existing).hexdigest()==BEFORE,'Installed ranked capture differs from the supported version')
    # Test actual inputs and ledger schemas before changing the capture template.
    with publish.lock(publish.STATE/'publisher.lock'):
        publish.prepare()
    write(APP,app_bytes(),0o644)
    (publish.STATE/'races').mkdir(exist_ok=True,mode=0o700)
    trusted_parent=publish.STATE/'races'
    require(trusted_parent.resolve()==trusted_parent and trusted_parent.stat().st_uid==0,'Wrong race telemetry directory')
    backup=BASE/'ready_capture.before-split-feed.py'
    if existing!=capture:
        if backup.exists():
            require(backup.read_bytes()==existing,'Unexpected capture backup')
        write(backup,existing,0o600)
    write(UNIT_FILE,SERVICE.encode(),0o644)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    # The worker retries even if the installer or its SSH session stops after this point.
    subprocess.run(['systemctl','enable','--now',UNIT],check=True)
    publish.sync(force=True)
    write(CAPTURE,capture,stat.S_IMODE(CAPTURE.stat().st_mode))
    for old in LEGACY:
        if subprocess.run(['systemctl','show',old,'--property=LoadState','--value'],capture_output=True,text=True).stdout.strip()=='loaded':
            subprocess.run(['systemctl','disable','--now',old],check=True)
    publish.sync()
    until=time.monotonic()+180
    while not worker_ready() and time.monotonic()<until:
        time.sleep(2)
    check()


def worker_ready():
    pid=subprocess.check_output(['systemctl','show',UNIT,'-p','MainPID','--value'],text=True).strip()
    ready=publish.STATE/'split-worker-ready'
    return pid not in ('','0') and ready.is_file() and ready.read_text()==pid


def check():
    trusted(APP)
    with zipfile.ZipFile(APP) as z:
        require(CAPTURE.read_bytes()==z.read('ready_capture.py'),'Capture update still pending. Rerun 1-APPLY.cmd.')
    subprocess.run(['systemctl','is-enabled',UNIT],check=True)
    subprocess.run(['systemctl','is-active',UNIT],check=True)
    require(worker_ready(),'Feed worker has not completed its first publication. Check its service log.')
    publish.check()


def watch():
    # Track SQLite data_version on long-lived connections. The minute pass also
    # picks up late race evidence, mode labels, archive cleanup and new databases.
    readers={}
    previous=None
    deadline=0
    try:
        while True:
            signature=[]
            for path in (publish.LEDGER,publish.DUOS,publish.QUEUE):
                if not path.is_file():
                    signature.append(None)
                    continue
                st=path.stat()
                # A read-only systemd file mount can outlive an atomic DB replacement.
                with os.scandir(path.parent) as entries:
                    inode=next((e.inode() for e in entries if e.name==path.name),None)
                if inode!=st.st_ino or not os.statvfs(path).f_flag & os.ST_RDONLY:
                    raise RuntimeError('Reopening the service mount for '+path.name)
                identity=(st.st_dev,st.st_ino)
                if path not in readers or readers[path][0]!=identity:
                    if path in readers:
                        readers[path][1].close()
                    db=ro(path)
                    db.rollback()
                    readers[path]=(identity,db)
                version=readers[path][1].execute('PRAGMA data_version').fetchone()[0]
                signature.append((identity,version))
            if signature!=previous or time.monotonic()>=deadline:
                publish.sync(force=previous is None)
                if previous is None:
                    atomic(publish.STATE/'split-worker-ready',str(os.getpid()).encode())
                previous=signature
                deadline=time.monotonic()+60
            time.sleep(5)
    finally:
        for _,db in readers.values():
            db.close()
