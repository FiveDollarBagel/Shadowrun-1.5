"""Read allocated storage on an Ubuntu game or downloads host. Emit aggregate JSON."""
import collections
import json
import os
from pathlib import Path
import re
import stat
import time

MOUNT_LABELS = ("/", "/opt", "/srv", "/var", "/var/lib", "/var/log", "/home", "/tmp", "/var/tmp")
ROOT_NAMES = {"bin", "boot", "etc", "home", "lib", "lib32", "lib64", "opt", "root", "sbin",
              "snap", "srv", "tmp", "usr", "var", "lost+found"}
PRIORITY = {"var": 0, "tmp": 1, "opt": 2, "srv": 3, "home": 4, "usr": 5}
SPECIAL = {"dev", "proc", "sys", "run"}
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def classify(parts):
    """Group known application trees. Output labels never contain filesystem input."""
    if not parts:
        return "root directory"
    top = parts[0]
    second = parts[1] if len(parts) > 1 else ""
    third = parts[2] if len(parts) > 2 else ""
    if (top, second) == ("var", "lib"):
        if third == "shadowrun-pkg5":
            if len(parts) > 3 and re.fullmatch(r"gu3-[0-9.]+", parts[3]):
                return "game publication rollback records"
            return "other publisher state and rollback records"
        if re.fullmatch(r"shadowrun-gu[0-9]+-(?:kit|release)", third):
            return "game-host update kits and rollback records"
        if third == "shadowrun-ranked-live":
            return {"responses": "ranked results and receipts",
                    "private": "ranked control records",
                    "match-diagnostics": "ranked match diagnostics"}.get(
                        parts[3] if len(parts) > 3 else "", "other ranked state")
        if third in {"shadowrun-ranked-live-delivery", "shadowrun-ranked-instances", "shadowrun-queue-live"}:
            return "ranked queue, delivery and instance state"
        if third.startswith("shadowrun-"):
            return "other Shadowrun application state"
        if third in {"docker", "containerd", "snapd"}:
            return "container and snap storage"
        if third == "apt":
            return "apt package indexes"
        return "other system application state"
    if (top, second) == ("var", "cache"):
        return "apt download cache" if parts[2:4] == ("apt", "archives") else "other system caches"
    if (top, second) == ("var", "log"):
        return "persistent journal" if third == "journal" else "other system logs"
    if top == "tmp" or (top, second) == ("var", "tmp"):
        name = second if top == "tmp" else third
        if re.fullmatch(r"shadowrun-rq3-kit-[0-9a-f]{32}", name):
            return "ranked match staging folders"
        if re.fullmatch(r"sr-match-(?:pull-)?[0-9a-f]{32}", name):
            return "temporary match-report exports"
        return "other temporary storage"
    if top == "opt":
        return {"shadowrun-dedicated": "public dedicated game",
                "shadowrun-ranked-live": "ranked installation",
                "shadowrun-ri3-test": "private ranked runtime copies"}.get(second, "other installed applications")
    if top == "srv":
        if second == "shadowrun-pkg5-incoming":
            return "staged publisher uploads"
        if second == "shadowrun-test-downloads" and third == "public":
            # URL prefixes are private and intentionally omitted from the report.
            return {"releases": "published game files", "launcher": "published launcher files"}.get(
                parts[4] if len(parts) > 4 else "", "other published files")
        return "other service data"
    if top == "home":
        return "public game Wine profile" if parts[1:3] == ("shadowrun", ".wine-shadowrun") else "other home storage"
    if top == "var":
        return "other variable data"
    if top == "usr":
        return "system programs and libraries"
    if top == "root":
        return "root home storage"
    return "other root filesystem data"


def mount_paths():
    """Includes same-device bind mounts so nested trees are never counted twice."""
    result = set()
    with open("/proc/self/mountinfo", "rb") as source:
        for line in source:
            path = line.split(b" ", 5)[4]
            path = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), path)
            result.add(os.fsdecode(path))
    return result


def capacity(path, label):
    v = os.statvfs(path)
    return dict(mount=label, capacity_bytes=v.f_frsize * v.f_blocks,
                used_bytes=v.f_frsize * (v.f_blocks - v.f_bfree),
                available_bytes=v.f_frsize * v.f_bavail, total_inodes=v.f_files,
                available_inodes=v.f_favail)


def root_allocation(root, mounted, seconds=70, max_entries=1500000):
    # Directory handles stay bound to the original tree even if an entry is renamed.
    deadline = time.monotonic() + seconds
    groups, roots, aliases, directories = collections.Counter(), collections.Counter(), set(), set()
    info = {"root_complete": True, "entry_limit": max_entries, "entries_seen": 0,
            "unreadable_or_changed": 0, "mounts_skipped": 0, "scan_limit_reached": False}
    root_fd = os.open(root, O_DIR)
    dev = os.fstat(root_fd).st_dev

    class Limit(Exception):
        pass

    def check():
        if info["entries_seen"] >= max_entries or time.monotonic() >= deadline:
            raise Limit()

    def account(st, parts):
        if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
            key = st.st_dev, st.st_ino
            if key in aliases:
                return
            aliases.add(key)
        size = st.st_blocks * 512
        groups[classify(parts)] += size
        label = "/" + parts[0] if parts and parts[0] in ROOT_NAMES else "other root entries"
        roots[label] += size

    def scan(dirfd, parts):
        check()
        ds = os.fstat(dirfd)
        if (ds.st_dev, ds.st_ino) in directories:
            return
        directories.add((ds.st_dev, ds.st_ino))
        account(ds, parts)
        with os.scandir(dirfd) as entries:
            # Scan application trees first if a time or entry limit is reached.
            if not parts:
                first = []
                for e in entries:
                    if len(first) >= 4096:
                        raise Limit()
                    first.append(e)
                entries = sorted(first, key=lambda e: PRIORITY.get(e.name, 10))
            for entry in entries:
                check()
                info["entries_seen"] += 1
                child = parts + (entry.name,)
                if (not parts and entry.name in SPECIAL) or ("/" + "/".join(child)) in mounted:
                    info["mounts_skipped"] += 1
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                    if st.st_dev != dev:
                        info["mounts_skipped"] += 1
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        if len(child) >= 100:
                            info["unreadable_or_changed"] += 1
                            continue
                        childfd = os.open(entry.name, O_DIR, dir_fd=dirfd)
                        try:
                            if not os.path.samestat(st, os.fstat(childfd)):
                                info["unreadable_or_changed"] += 1
                                continue
                            scan(childfd, child)
                        finally:
                            os.close(childfd)
                    else:
                        account(st, child)
                except OSError:
                    info["unreadable_or_changed"] += 1
    try:
        scan(root_fd, ())
    except Limit:
        info["scan_limit_reached"] = True
    except OSError:
        info["unreadable_or_changed"] += 1
    finally:
        os.close(root_fd)
    info["root_complete"] = not info["scan_limit_reached"] and not info["unreadable_or_changed"]
    return info, roots, groups


def deleted_open(root_dev, proc=Path("/proc"), secs=4, max_fds=100000):
    """Use descriptor metadata; never read names, links, process arguments or data."""
    seen, allocated, checked, skipped = set(), 0, 0, 0
    deadline = time.monotonic() + secs
    limited = False
    try:
        with os.scandir(proc) as procs:
            for p in procs:
                if time.monotonic() >= deadline or checked >= max_fds:
                    limited = True
                    break
                if not p.name.isdigit():
                    continue
                try:
                    with os.scandir(Path(p.path) / "fd") as fds:
                        for handle in fds:
                            if time.monotonic() >= deadline or checked >= max_fds:
                                limited = True
                                break
                            checked += 1
                            try:
                                st = handle.stat(follow_symlinks=True)
                            except FileNotFoundError:
                                continue
                            except OSError:
                                skipped += 1
                                continue
                            if st.st_nlink or st.st_dev != root_dev or not stat.S_ISREG(st.st_mode):
                                continue
                            if st.st_ino not in seen:
                                seen.add(st.st_ino)
                                allocated += st.st_blocks * 512
                except FileNotFoundError:
                    continue
                except OSError:
                    skipped += 1
    except OSError:
        skipped += 1
    return dict(allocated_bytes=allocated, files=len(seen), complete=not limited and not skipped)


def collect(root=Path("/"), mounts=None, proc=Path("/proc")):
    started = time.monotonic()
    mounted = mount_paths() if mounts is None else mounts
    filesystems = [capacity(root, "/")]
    for label in MOUNT_LABELS[1:]:
        if label in mounted:
            filesystems.append(capacity(root / label.lstrip("/"), label))
    coverage, roots, groups = root_allocation(root, mounted)
    return dict(schema="shadowrun.vps-space.v1", filesystems=filesystems, coverage=coverage,
                top_level=[{"directory": key, "allocated_bytes": val} for key, val in roots.most_common()],
                largest_categories=[{"category": key, "allocated_bytes": val} for key, val in groups.most_common(12)],
                categories=dict(groups.most_common()),
                deleted_open=deleted_open(root.stat().st_dev, proc), elapsed_seconds=round(time.monotonic()-started, 2),
                measured_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


if __name__ == "__main__":
    os.nice(10)
    print(json.dumps(collect()))
