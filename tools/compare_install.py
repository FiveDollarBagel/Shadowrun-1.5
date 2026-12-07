"""Compare the files in a local extracted PC install with a published manifest."""
import argparse
from pathlib import Path
import json
import hashlib

def compare(root, target):
    target_by_name = {n.casefold(): (n, v) for n,v in target.items()}
    assert len(target_by_name) == len(target), 'Case collision in manifest'
    found, removed, modified, added, skipped = set(),[],[],[],[]
    for p in root.rglob('*'):
        n = p.relative_to(root).as_posix()
        if p.is_symlink():
            skipped.append(n)
            continue
        if not p.is_file():
            continue
        key = n.casefold()
        if key in found:
            raise ValueError('Duplicate Windows path: ' + n)
        found.add(key)
        if key not in target_by_name:
            removed.append(n)
            continue
        path, after = target_by_name[key]
        with p.open('rb') as f:
            before = hashlib.file_digest(f, 'sha256').hexdigest()
        if before != after['sha256']:
            modified.append({'path':path,'localSha256':before,'releaseSha256':after['sha256']})
    added = [n for k,(n,_) in target_by_name.items() if k not in found]
    return {'onlyInLocalInstall':sorted(removed),'changed':sorted(modified,key=lambda r:r['path']),
            'onlyInRelease':sorted(added),'skippedLinks':sorted(skipped),
            'identical':len(target)-len(modified)-len(added)}

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    p.add_argument('manifest',type=Path)
    a=p.parse_args()
    if not a.directory.is_dir():p.error('Supply an extracted game directory')
    print(json.dumps(compare(a.directory,json.loads(a.manifest.read_text())['files']),indent=2))
