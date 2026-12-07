"""Read-only allocated space by ranked staging artifact and queue status."""
import collections
import contextlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

RUNDIR = re.compile(r"shadowrun-rq3-kit-([a-f0-9]{32})")
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
DB = Path('/var/lib/shadowrun-queue-live/queue.sqlite3')
SELECT = "SELECT m.status,l.phase FROM matches m LEFT JOIN live_runs l ON l.match_id=m.id WHERE m.id=?"
OBSERVATIONS = {
    'ready-observations.jsonl': 'readiness observations',
    'match-observations.json': 'match observations',
    'performance-timing.log': 'performance timing logs',
    'scoreboard-capture.tar.gz': 'scoreboard archives',
    'startup.ppm': 'startup screenshots',
    'resource-access.jsonl': 'resource-access logs',
    'relay-metadata.json': 'relay diagnostics',
}


def group(parts):
    name = parts[-1]
    if len(parts) == 1:
        if name == 'report.tar.gz':
            return 'staged final report archives'
        if name == 'controller.log':
            return 'controller logs'
        if name.endswith(('.py', '.dll', '.exe')):
            return 'controller and game payload files'
    if 'report' in parts or re.search(r'(?:\.tar\.gz|\.jsonl?|\.log|\.ppm)$', name, re.I):
        if name in OBSERVATIONS:
            return OBSERVATIONS[name]
        if 'delivery' in parts:
            return 'result delivery artifacts'
        if name.endswith(('.tar.gz', '.zip')):
            return 'other archives'
        return 'other reports and control files'
    return 'other staged files'


def match_group(row):
    if not row:
        return 'absent from queue database'
    status, phase = row
    if status == 'cancelled':
        return 'cancelled matches'
    if phase in ('review', 'closed_review'):
        return 'review matches'
    if status == 'diagnostic_complete' and phase == 'completed':
        return 'completed matches'
    return 'other queue states'


def mounts():
    with open('/proc/self/mountinfo','rb') as stream:
        return {os.fsdecode(re.sub(rb'\\([0-7]{3})', lambda m: bytes([int(m[1],8)]), row.split()[4])) for row in stream}


def collect(roots=(Path('/tmp'),Path('/var/tmp')), workspace=Path('/opt/shadowrun-ri3-test'),
            database=DB, max_entries=200000, seconds=30, mountpoints=None, owner=0):
    try:
        os.nice(5)
    except OSError:
        pass
    started = time.monotonic()
    limit = started + seconds
    coverage = dict(complete=True, entries_seen=0, stage_directories=0, other_device_or_mount=0,
                    skipped_untrusted=0, changed_or_unreadable=0, status_lookup_errors=0,
                    database_available=False, limit_reached=False)
    by_artifact = collections.Counter()
    by_status = collections.Counter()
    folders = collections.Counter()
    matrix = collections.defaultdict(collections.Counter)
    links, dirs = set(), set()
    device = os.stat(workspace).st_dev
    mountpoints = mounts() if mountpoints is None else mountpoints

    class Limit(Exception):
        pass

    def step():
        if coverage['entries_seen'] >= max_entries or time.monotonic() >= limit:
            raise Limit()
        coverage['entries_seen'] += 1

    def add(category, label, st):
        if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
            key = (st.st_dev,st.st_ino)
            if key in links:
                return
            links.add(key)
        size = st.st_blocks * 512
        by_artifact[category] += size
        by_status[label] += size
        matrix[label][category] += size

    def scan(fd, path, parts, label):
        node = os.fstat(fd)
        key = node.st_dev, node.st_ino
        if key in dirs:
            return
        dirs.add(key)
        add('directory metadata', label, node)
        with os.scandir(fd) as entries:
            for item in entries:
                step()
                subpath = path + '/' + item.name
                relative = (*parts,item.name)
                try:
                    st = item.stat(follow_symlinks=False)
                    if st.st_dev != device or subpath in mountpoints:
                        coverage['other_device_or_mount'] += 1
                    elif stat.S_ISDIR(st.st_mode):
                        if len(relative) > 36:
                            coverage['changed_or_unreadable'] += 1
                            continue
                        child = os.open(item.name, DIR, dir_fd=fd)
                        try:
                            if os.path.samestat(st,os.fstat(child)):
                                scan(child,subpath,relative,label)
                            else:
                                coverage['changed_or_unreadable'] += 1
                        finally:
                            os.close(child)
                    else:
                        add(group(relative) if stat.S_ISREG(st.st_mode) else 'links and special entries', label, st)
                except OSError:
                    coverage['changed_or_unreadable'] += 1

    def status_for(mid, db):
        if db is not None:
            try:
                return match_group(db.execute(SELECT,(mid,)).fetchone())
            except sqlite3.DatabaseError:
                coverage['status_lookup_errors'] += 1
        return 'queue status unavailable'

    with contextlib.ExitStack() as handles:
        db = None
        try:
            if all(not p.is_symlink() for p in (database,*database.parents)) and database.is_file():
                db = sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=0.1, isolation_level=None)
                handles.callback(db.close)
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA query_only=ON")
                db.set_progress_handler(lambda: int(time.monotonic() >= limit), 5000)
                coverage['database_available'] = True
        except (OSError,sqlite3.DatabaseError):
            db = None
        try:
            for root in roots:
                try:
                    parent = os.open(root,DIR)
                    try:
                        with os.scandir(parent) as entries:
                            for item in entries:
                                step()
                                match = RUNDIR.fullmatch(item.name)
                                if not match:
                                    continue
                                try:
                                    st = item.stat(follow_symlinks=False)
                                    path = str(root/item.name)
                                    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
                                        coverage['skipped_untrusted'] += 1
                                        continue
                                    if st.st_dev != device or path in mountpoints:
                                        coverage['other_device_or_mount'] += 1
                                        continue
                                    child = os.open(item.name,DIR,dir_fd=parent)
                                    try:
                                        if not os.path.samestat(st,os.fstat(child)):
                                            coverage['changed_or_unreadable'] += 1
                                            continue
                                        label = status_for(match[1], db)
                                        folders[label] += 1
                                        coverage['stage_directories'] += 1
                                        scan(child,path,(),label)
                                    finally:
                                        os.close(child)
                                except OSError:
                                    coverage['changed_or_unreadable'] += 1
                    finally:
                        os.close(parent)
                except OSError:
                    coverage['changed_or_unreadable'] += 1
        except Limit:
            coverage['limit_reached'] = True
    coverage['complete'] = not (coverage['limit_reached'] or coverage['changed_or_unreadable'] or coverage['skipped_untrusted'])
    return dict(schema='shadowrun.ranked-staging-space.v1',
                scope='Root-owned ranked staging folders on the ranked launch filesystem. Allocated bytes. No temporary file has been verified for deletion.',
                total_allocated_bytes=sum(by_artifact.values()), by_artifact=dict(by_artifact.most_common()),
                by_match_status=dict(by_status.most_common()), folders_by_status=dict(folders),
                by_status_and_artifact={label:dict(items.most_common()) for label,items in matrix.items()},
                coverage=coverage)


if __name__=='__main__':
    print(json.dumps(collect(),indent=2))
