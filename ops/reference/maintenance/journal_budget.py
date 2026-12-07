"""Reclaim cold default-namespace archived journals on a Shadowrun VPS."""
import fcntl
import grp
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

GIB = 1024 ** 3
TARGET = GIB
ROLES = {'game': '192.0.2.10', 'downloads': '192.0.2.20'}
ARCHIVE = re.compile(r'(?:system|user-[0-9]+)@[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{16}\.journal')
PLAN = '.shadowrun-vacuum-plan-v1'
GUARD = 'shadowrun-ranked-bot.service'
MARKERS = (
    ('Ranked connected.*Best of 3 queues ready', 'Ranked connected. 2v2, 4v4 Best of 1 and Best of 3 queues ready.'),
    ('Ranked maintenance commands registered', 'Ranked maintenance commands registered: /pause-queue and /resume-queue.'),
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(args, strict=True):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=90,
                          env=dict(os.environ, LC_ALL='C'))
    if strict and proc.returncode:
        raise RuntimeError(f'{Path(args[0]).name} returned {proc.returncode}')
    return proc


def invocation(run):
    value = run(['systemctl', 'show', GUARD, '--property=InvocationID', '--value']).stdout.strip()
    require(re.fullmatch('[0-9a-f]{32}', value), 'Could not identify the current ranked bot invocation')
    return value


def has_marker(run, inv, marker, path=None):
    pattern, literal = marker
    args = ['journalctl', '--no-pager','-q','-n','1','-o','cat','--grep='+pattern,
            '_SYSTEMD_INVOCATION_ID='+inv]
    if path is not None:
        args.append('--file='+str(path))
    proc = run(args, strict=False)
    return proc.returncode == 0 and literal in proc.stdout


def journals(folder):
    files = {}
    for p in folder.iterdir():
        if not p.name.endswith(('.journal', '.journal~')):
            continue
        s = p.lstat()
        require(stat.S_ISREG(s.st_mode), 'Unexpected journal file type')
        files[p.name] = s
    require(len(files) <= 2048, 'Unexpected number of journal files')
    return files


def free(path):
    s = os.statvfs(path)
    return s.f_frsize * s.f_bavail


def measure(folder, root):
    items = journals(folder)
    archive = sum(s.st_blocks * 512 for n,s in items.items() if ARCHIVE.fullmatch(n))
    active = sum(s.st_blocks * 512 for n,s in items.items() if '@' not in n and n.endswith('.journal'))
    return dict(journal_bytes=sum(s.st_blocks*512 for s in items.values()), archived_bytes=archive,
                active_bytes=active, free_bytes=free(folder), root_free_bytes=free(root),
                same_device_as_root=folder.stat().st_dev == root.stat().st_dev)


def same_file(before, after):
    return (os.path.samestat(before, after) and stat.S_ISREG(after.st_mode)
            and before.st_uid == after.st_uid and before.st_mode == after.st_mode
            and before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns)


def check_directory_mode(path, s, owner):
    # Ubuntu may grant its syslog service write access to /var/log itself.
    shared_log_parent = path == Path('/var/log') and grp.getgrgid(s.st_gid).gr_name in ('root', 'syslog')
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == owner and not s.st_mode & 0o002
            and (not s.st_mode & 0o020 or shared_log_parent),
            'Unexpected journal-directory ownership or permissions')
    return s


def checked_directory(path, owner):
    return check_directory_mode(path, path.lstat(), owner)


def pin_directory(path, owner):
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    current = Path('/')
    fd = os.open(current, flags)
    try:
        check_directory_mode(current, os.fstat(fd), owner)
        for part in path.parts[1:]:
            current = current / part
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            check_directory_mode(current, os.fstat(fd), owner)
        return fd
    except BaseException:
        os.close(fd)
        raise


def clear_plan(folder, owner):
    plan = folder / PLAN
    info = checked_directory(plan, owner)
    require(info.st_dev == folder.stat().st_dev and stat.S_IMODE(info.st_mode) & 0o777 == 0o700,
            'Unexpected temporary plan directory')
    for link in plan.iterdir():
        s = link.lstat()
        require(ARCHIVE.fullmatch(link.name) and stat.S_ISREG(s.st_mode)
                and s.st_uid == owner and not s.st_mode & 0o022, 'Unexpected file in temporary plan')
        original = folder / link.name
        if not os.path.lexists(original):
            # Preserve an archive if journald aged it out while the temporary link existed.
            os.link(link, original, follow_symlinks=False)
        require(os.path.samestat(original.lstat(), s), 'Temporary archive binding changed')
        link.unlink()
    plan.rmdir()


def proposed(folder, items, approved, target, run, owner):
    """Ask journalctl to select cold archives. The plan does not hold extra data blocks."""
    plan = folder / PLAN
    plan.mkdir(mode=0o700)
    try:
        for name in approved:
            path = folder / name
            require(same_file(items[name], path.lstat()), 'Archived journal changed before planning')
            os.link(path, plan / name, follow_symlinks=False)
            require(same_file(items[name], (plan / name).lstat()), 'Archive link changed')
        run(['journalctl', '--directory='+str(plan), '--vacuum-size='+str(target)])
        return [name for name in approved if not os.path.lexists(plan/name)]
    finally:
        clear_plan(folder, owner)


def protect_ranked(folder, items, inv, run):
    # Retain one actual journal inode for each marker that the shipped health
    # check reads. A marker can also reside in the active journal after rotation.
    matches = set()
    remaining = list(MARKERS)
    ordered = sorted(items, key=lambda name:items[name].st_mtime_ns, reverse=True)
    for name in ordered:
        if not name.endswith('.journal'):
            continue
        for marker in remaining.copy():
            if has_marker(run, inv, marker, folder/name):
                require(os.path.samestat(items[name], (folder/name).lstat()), 'Marker journal changed during lookup')
                matches.add(name)
                remaining.remove(marker)
        if not remaining:
            return matches
    raise RuntimeError('Cannot locate both current ranked health records in the persistent journals')


def maintain(action, role, folder, run=command, owner=0, target=TARGET, root=Path('/'), directory_fd=None):
    before = measure(folder, root)
    result = dict(schema='shadowrun.journal-budget.v1', action=action, role=role,
                  target_bytes=target, before=before, protected_archives=0, protected_bytes=0,
                  archived_files_removed=0, outcome='checked')
    lock = os.dup(directory_fd) if directory_fd is not None else os.open(folder, os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        if action!='apply':
            result['incomplete_plan']=os.path.lexists(folder/PLAN)
        else:
            if os.path.lexists(folder/PLAN):
                clear_plan(folder, owner)
            if before['journal_bytes'] <= target:
                result['outcome'] = 'already_within_target'
            else:
                inv = invocation(run) if role=='game' else None
                if inv:
                    require(all(has_marker(run, inv, m) for m in MARKERS), 'Current ranked startup evidence unavailable')
                run(['journalctl', '--rotate'])
                items = journals(folder)
                pinned = protect_ranked(folder, items, inv, run) if inv else set()
                result['protected_archives'] = len([n for n in pinned if ARCHIVE.fullmatch(n)])
                result['protected_bytes'] = sum(items[n].st_blocks*512 for n in pinned if ARCHIVE.fullmatch(n))
                owned = [n for n,s in items.items() if ARCHIVE.fullmatch(n) and s.st_uid==owner
                         and s.st_nlink==1 and not s.st_mode & 0o022 and s.st_dev==folder.stat().st_dev]
                fixed_bytes = sum(s.st_blocks*512 for n,s in items.items() if n not in owned)
                selected = proposed(folder, items, owned, max(1, target-fixed_bytes), run, owner) if owned else []
                if inv:
                    require(invocation(run)==inv, 'Ranked bot invocation changed during planning')
                for name in selected:
                    if name in pinned:
                        continue
                    path = folder/name
                    now = path.lstat()
                    require(same_file(items[name], now) and now.st_nlink==1, 'Archived journal changed during cleanup')
                    path.unlink()
                    result['archived_files_removed'] += 1
                os.fsync(lock)
                if inv:
                    require(invocation(run)==inv and all(has_marker(run,inv,m) for m in MARKERS),
                            'Current ranked startup evidence could not be reverified')
                result['outcome'] = 'applied'
    except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
        result['outcome']='incomplete'
        result['error']=str(exc)
    finally:
        os.close(lock)
    after = measure(folder,root)
    result.update(after=after, journal_bytes_reduced=before['journal_bytes']-after['journal_bytes'],
                  free_bytes_change=after['free_bytes']-before['free_bytes'])
    return result


def main(action, role):
    require(action in ('check','preview','apply') and role in ROLES,'Expected check/preview/apply and game/downloads')
    require(os.geteuid()==0, 'The host operation requires root')
    addrs = json.loads(command(['ip','-j','-4','addr','show']).stdout)
    require(any(item.get('local')==ROLES[role] for link in addrs for item in link.get('addr_info',[])), 'Wrong VPS role')
    mid = Path('/etc/machine-id').read_text().strip()
    require(re.fullmatch('[0-9a-f]{32}',mid),'Invalid local machine ID')
    folder = Path('/var/log/journal')/mid
    fd = pin_directory(folder, 0)
    try:
        # Both this process and its journalctl children see the same directory
        # inode even if /var/log, a managed ancestor, is concurrently renamed.
        pinned = Path('/proc') / str(os.getpid()) / 'fd' / str(fd)
        return maintain(action, role, pinned, directory_fd=fd)
    finally:
        os.close(fd)


if __name__=='__main__':
    try:
        result=main(*sys.argv[1:])
    except (OSError,RuntimeError,ValueError,TypeError,subprocess.SubprocessError) as exc:
        result=dict(schema='shadowrun.journal-budget.v1', outcome='incomplete', error=str(exc))
    print(json.dumps(result,sort_keys=True))
