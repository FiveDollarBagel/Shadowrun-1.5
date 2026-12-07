"""Offline role snapshots with GNU tar on Linux. Never starts or stops a service."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
TAR_OPTIONS = ['--numeric-owner', '--acls', '--xattrs', '--xattrs-include=*', '--sparse']

def run(args, **kw):
    return subprocess.run(args, check=True, **kw)

def selected(root, profile, extras):
    patterns = json.loads((HERE / (profile + '.json')).read_text())['paths']
    paths = set()
    for pattern in patterns + extras:
        if not pattern or pattern.startswith(('/', '-')) or '..' in PurePosixPath(pattern).parts or pattern in ('.', '**', '*'):
            raise ValueError('Use a scoped, root-relative path')
        found = list(root.glob(pattern))
        if pattern in extras and not found:
            raise ValueError('No match for requested extra path: ' + pattern)
        for path in found:
            if not path.parent.resolve().is_relative_to(root):
                raise ValueError('Linked parent outside source root')
            paths.add(path.relative_to(root))
    return [str(p) for p in sorted(paths) if not any(parent in paths for parent in p.parents)]

def digest(file):
    with file.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def capture(args):
    root = args.root.resolve()
    names = selected(root, args.role, args.include)
    if not names:
        raise ValueError('Empty role inventory')
    if args.action == 'inventory':
        print('\n'.join(names))
        return
    if not args.quiesced:
        raise ValueError('Pause queues, drain matches and stop writers before --quiesced')
    if root == Path('/'):
        units = subprocess.check_output(['systemctl','list-units','--all','--no-legend','--plain','--no-pager','shadowrun*'], text=True)
        if any(len(line.split()) >= 4 and line.split()[2] in ('active','activating','deactivating','reloading') for line in units.splitlines()):
            raise ValueError('A Shadowrun unit is active or changing state')
    archive = args.output.absolute()
    if any(archive.parent.resolve().is_relative_to((root / n).resolve()) for n in names):
        raise ValueError('Archive destination overlaps selected inputs')
    with tempfile.TemporaryDirectory(dir=archive.parent) as tmp:
        tmp = Path(tmp)
        source_list = tmp / 'paths'
        source_list.write_bytes(b''.join(os.fsencode(n) + b'\0' for n in names))
        artifact = tmp / 'snapshot'
        run(['tar','--create','--gzip','--file',artifact,*TAR_OPTIONS,'--directory',root,'--null','--verbatim-files-from','--files-from',source_list])
        artifact.chmod(0o600)
        checksum = digest(artifact)
        os.link(artifact, archive)  # Atomically refuses an existing destination.
    print(checksum + '  ' + archive.name)

def inspect_archive(archive):
    names, links, hardlinks = {}, set(), []
    with tarfile.open(archive, 'r:gz') as tar:
        for entry in tar:
            name = PurePosixPath(entry.name)
            if str(name) in ('', '.') or name.is_absolute() or '..' in name.parts or name in names:
                raise ValueError('Invalid or duplicate archive path')
            if not (entry.isdir() or entry.isfile() or entry.issym() or entry.islnk()):
                raise ValueError('Special file in archive')
            names[name] = entry.isfile()
            if entry.issym() or entry.islnk():
                links.add(name)
            if entry.islnk():
                hardlinks.append(PurePosixPath(entry.linkname))
    if not names or any(parent in links for n in names for parent in n.parents):
        raise ValueError('Empty archive or member under a link')
    if any(not names.get(target,False) for target in hardlinks):
        raise ValueError('Hard link does not point to a regular archived file')

def stage(args):
    archive = args.archive.resolve(strict=True)
    if digest(archive) != args.sha256.lower():
        raise ValueError('Snapshot checksum mismatch')
    inspect_archive(archive)
    dest = args.destination.absolute()
    dest.mkdir(mode=0o700, parents=False, exist_ok=False)
    run(['tar','--extract','--gzip','--file',archive,*TAR_OPTIONS,'--same-permissions','--delay-directory-restore','--directory',dest])
    print('Staged snapshot in ' + str(dest))

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True, dest='action')
    for name in ('inventory','capture'):
        p = actions.add_parser(name)
        p.add_argument('role', choices=('game','web'))
        p.add_argument('--root', type=Path, default=Path('/'))
        p.add_argument('--include', action='append', default=[], metavar='RELATIVE_PATH')
        if name == 'capture':
            p.add_argument('--quiesced', action='store_true')
            p.add_argument('--output', type=Path, required=True)
    p = actions.add_parser('stage')
    p.add_argument('archive', type=Path)
    p.add_argument('sha256')
    p.add_argument('destination',type=Path)
    args = parser.parse_args()
    if args.action == 'stage':
        stage(args)
    else:
        capture(args)

if __name__ == '__main__':
    main()
