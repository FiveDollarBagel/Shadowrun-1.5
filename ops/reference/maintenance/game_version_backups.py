"""Survey game-host releases. All known .10 rollback components are protected."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

KEEP = ['1.5.0.09', '1.5.0.08']
REASONS = {
    '/var/lib/shadowrun-gu08/backup': 'The .08 verifier reads all three pre-.08 files, including when checking .08 itself.',
    '/var/lib/shadowrun-gu08': 'Contains the .08 public DLL used by the .09 rollback and the GU08 receipt.',
    '/var/lib/shadowrun-gu08-kit': 'Contains the .08 offline update and verifier.',
    '/var/lib/shadowrun-gu09-release/backup': 'The GU09 receipt uses these backups to restore the .08 ranked server.',
    '/var/lib/shadowrun-gu09-release': 'Supplies the public DLL used by .09 and .10, the .08 rollback files and the GU09 receipt.',
    '/var/lib/shadowrun-gu10-release': 'The GU10 updater contains the previous ranked files and records the source profile.',
    '/var/lib/shadowrun-ranked-09-followup': 'The GU10 verifier checks this previous ranked profile when present.',
    '/var/lib/shadowrun-ranked-09-results-test': 'The GU10 verifier checks this previous ranked profile when present.',
    '/var/lib/shadowrun-ranked-disk-hotfix': 'Contains the active optional ranked patch and its rollback.',
}
ROOTS = ('/var/lib','/var/backups','/opt','/srv','/root','/home/shadowrun','/backup','/backups','/mnt')
SENSITIVE = re.compile(r'(secret|password|credent|private.?key|api.?key|token)', re.I)
HINT = re.compile(r'(backups?|restores?|snapshots?|rollback|\.bak(?:\.|$)|1\.5\.0\.\d+|(?:^|[-_])gu0?\d+(?:$|[-_]))', re.I)
GAME = re.compile(r'(?:shadowrun|^sr[-_.]|^gu0?\d+(?:[-.]|$))', re.I)
SAFE_NAME = re.compile(r'[A-Za-z0-9 _.+()\[\]-]{1,160}')
V = re.compile(r'(?<![\d.])1\.5\.0\.(\d{1,2})(?![\d.])|(?:^|[-_])gu0?(\d{1,2})(?:$|[-_])', re.I)


def plain(path):
    try:
        mode = path.lstat().st_mode
        return stat.S_ISDIR(mode) or stat.S_ISREG(mode)
    except (OSError, ValueError):
        return False


def children(directory):
    try:
        with os.scandir(directory) as it:
            for entry in it:
                if SAFE_NAME.fullmatch(entry.name) and not SENSITIVE.search(entry.name):
                    yield Path(entry.path)
    except (OSError, ValueError):
        return


def game_versions(path):
    return sorted({int(a or b) for a,b in V.findall(path.name)})


def find_paths(root):
    paths = {}
    for name, reason in REASONS.items():
        p = root / name.lstrip('/')
        if plain(p):
            paths[p] = ('protected', reason)

    for parent in ROOTS:
        parent_path = root/parent.lstrip('/')
        if not plain(parent_path) or not parent_path.is_dir():
            continue
        for p in children(parent_path):
            if not plain(p) or not GAME.search(p.name):
                continue
            branded = bool(HINT.search(p.name)) or parent in ('/var/backups', '/backup', '/backups')
            if branded and p not in paths:
                paths[p] = ('unclassified', 'Release or backup name only. Contents and external restore references are unverified.')
            if not p.is_dir():
                continue
            for child in children(p):
                if HINT.search(child.name) and plain(child) and child not in paths:
                    known = '/'+str(p.relative_to(root)) in REASONS
                    if known:
                        paths[child] = ('protected', 'Part of a preserved release or rollback kit.')
                    else:
                        paths[child] = ('unclassified', 'Possible game backup. Contents and external restore references are unverified.')
    return sorted(paths.items(), key=lambda row: (row[1][0] != 'protected', str(row[0])))


def allocated(path, remaining):
    if remaining <= 0:
        return None
    try:
        if path.is_file():
            return path.stat().st_blocks*512
        result = subprocess.run(['du','-s','-x','-B1','--',str(path)], capture_output=True,
                                text=True, timeout=min(10,remaining), check=True)
        return int(result.stdout.split(maxsplit=1)[0])
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def inspect(root=Path('/'),action='preview'):
    end = time.monotonic()+50
    rows = []
    located = find_paths(root)
    for path, (kind, reason) in located[:96]:
        size = allocated(path,end-time.monotonic())
        rows.append({'path':'/'+str(path.relative_to(root)), 'classification':kind,
                     'allocated_bytes':size, 'versions_in_name':game_versions(path),
                     'reason':reason})
    skipped = ['GU08 requires its pre-.08 ranked backups even for its own CHECK. GU09 and GU10 continue to use the other retained release files.',
               'Unclassified snapshots are preserved. A name or file date alone cannot establish what a rollback requires.']
    return {'host':'ranked/public game host','action':action,'keep_versions':KEEP,'eligible_count':0,'eligible_bytes':0,
            'candidates':[],'removed_count':0,'removed_bytes':0,'skipped':skipped,'inventory':rows,
            'inventory_truncated':len(located)>len(rows),'unmeasured':sum(x['allocated_bytes'] is None for x in rows),
            'inventory_note':'Allocated bytes; directories may contain another listed row. Do not sum nested rows.'}


if __name__=='__main__':
    if len(sys.argv)!=2 or sys.argv[1] not in ('preview','apply'):
        raise SystemExit('Expected preview or apply')
    print(json.dumps(inspect(action=sys.argv[1]), separators=(',',':')))
