"""Collect evidence and recover the Shadowrun public dedicated service."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
import uuid

UNIT = "shadowrun-dedicated.service"
GAME = Path("/opt/shadowrun-dedicated/game")
STORE = Path("/var/lib/shadowrun-public-recovery")
PUBLIC_IP = "192.0.2.10"
GAME_PORT = 1000
RANKED = ("shadowrun-ri3-*.service", "shadowrun-rq3-controller-*.service",
          "shadowrun-rq4a-probe-*.service")
PROPS = ("LoadState ActiveState SubState Result ExecMainCode ExecMainStatus NRestarts "
         "ActiveEnterTimestamp ExecMainStartTimestamp ExecMainExitTimestamp MainPID "
         "ControlGroup InvocationID Restart MemoryPeak MemoryMax").split()
ERROR = (r"crash|exception|fault|backtrace|unhandled|failed|fatal|signal|dump|killed|"
         r"out of memory|oom|restart|start.limit|stopping |stopped |starting |started |"
         r"deactivated|watchdog|assert|terminat|exited|access violation|no space left")
KERNEL_ERROR = r"oom.kill|out of memory|killed process|segfault|I/O error|read.only file system"
SENSITIVE = re.compile(r"password|authorization|secret|token|join.ticket|admission.key|private.key", re.I)


def utc(epoch=None):
    return dt.datetime.fromtimestamp(time.time() if epoch is None else epoch, dt.timezone.utc).isoformat(timespec="seconds")


def run(args, timeout=10):
    try:
        p = subprocess.run(args, capture_output=True, text=True, errors="replace",
                           env=dict(os.environ, LC_ALL="C", TZ="UTC", SYSTEMD_COLORS="0"),
                           timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()[:1200]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


def service_state():
    rc, out, err = run(["systemctl", "show", UNIT, "-p", ",".join(PROPS)])
    state = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if rc or not state:
        state["query_error"] = err or "No unit properties returned"
    return state


def sockets(proc):
    inodes = set()
    for fd in (proc / "fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    ports = set()
    for table in ("udp", "udp6"):
        path = proc / "net" / table
        if path.exists():
            for row in path.read_text().splitlines()[1:]:
                fields = row.split()
                if len(fields) > 9 and fields[9] in inodes:
                    ports.add(int(fields[1].split(":")[-1], 16))
    return sorted(ports.intersection({GAME_PORT, GAME_PORT + 10}))


def processes(group):
    if not group or not group.startswith("/system.slice/") or ".." in Path(group).parts:
        return []
    base = Path("/sys/fs/cgroup") / group.lstrip("/")
    games = []
    for members in base.rglob("cgroup.procs"):
        try:
            pids = members.read_text().split()
        except FileNotFoundError:
            continue
        for pid in pids:
            proc = Path("/proc") / pid
            try:
                args = (proc / "cmdline").read_bytes().lower().split(b"\0")
                if args[0].replace(b"\\", b"/").split(b"/")[-1] == b"shadowrun.exe" and b"-dedicated" in args:
                    ticks = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
                    games.append(dict(pid=int(pid), start_ticks=int(ticks), udp=sockets(proc)))
            except (FileNotFoundError, ProcessLookupError):
                continue
    return games


def parse_listing(packet, addresses):
    if len(packet) < 16:
        raise ValueError("Short directory reply")
    magic, version, count, _ = struct.unpack_from("<4I", packet)
    if (magic, version) != (0x32445253, 2) or count > 16 or len(packet) < 16 + count * 192:
        raise ValueError("Unexpected directory reply")
    rows = []
    for i in range(count):
        row = packet[16+i*192:16+(i+1)*192]
        if socket.inet_ntoa(row[12:16]) in addresses and struct.unpack_from(">H", row, 16)[0] == GAME_PORT:
            rows.append(dict(players=struct.unpack_from("<I", row, 112)[0],
                             capacity=struct.unpack_from("<I", row, 4)[0]))
    return rows


def directory():
    addresses = {PUBLIC_IP, "127.0.0.1", *run(["hostname", "-I"])[1].split()}
    packet = struct.pack("<4I", 0x31445253, 2, 2, 0) + bytes(208)
    errors = []
    for host in (PUBLIC_IP, "127.0.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1.3)
                sock.connect((host, 3075))
                sock.send(packet)
                rows = parse_listing(sock.recv(65535), addresses)
                return dict(responded=True, public_entries=rows)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
    return dict(responded=False, public_entries=[], errors=errors)


def snapshot():
    state = service_state()
    games = processes(state.get("ControlGroup"))
    listing = directory()
    listed = len(listing["public_entries"]) == 1
    ready = (state.get("ActiveState") == "active" and len(games) == 1
             and GAME_PORT in games[0]["udp"] and listed)
    return dict(utc=utc(), unit=state, games=games, directory=listing, ready=ready)


def ranked():
    rc, out, err = run(["systemctl", "list-units", "--all", "--plain", "--no-pager",
                        "--no-legend", "--type=service", *RANKED])
    units = []
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] in ("active", "activating", "reloading", "deactivating", "refreshing"):
            units.append(fields[0])
    return dict(active=units, error=(err or "Could not list units") if rc else "")


def lines(text, limit):
    return [line[:700] for line in text.splitlines() if not SENSITIVE.search(line)][-limit:]


def log(args, limit):
    rc, out, err = run(args, timeout=15)
    return dict(exit_code=rc, lines=lines(out, limit), detail=lines(err, 3))


def recent_files():
    result = []
    for prefix in ("Shadowrun_crash_", "Shadowrun_xlive_lan_trace_"):
        candidates = []
        for path in GAME.glob(prefix + "*.txt"):
            try:
                info = path.lstat()
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                candidates.append((info.st_mtime, path))
        for _, path in sorted(candidates, reverse=True)[:3]:
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    info = os.fstat(f.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    head = f.read(65536)
                    tail = b""
                    if info.st_size > len(head):
                        f.seek(max(len(head), info.st_size - 98304))
                        tail = f.read(98304)
                text = (head + b"\n" + tail).decode("utf8", "replace")
                if prefix == "Shadowrun_crash_":
                    selected = lines(text, 125)
                else:
                    selected = lines("\n".join(line for line in text.splitlines()
                                              if re.search(ERROR, line, re.I)), 24)
                result.append(dict(file=path.name, modified_utc=utc(info.st_mtime),
                                   bytes=info.st_size, excerpt=selected))
            except OSError as exc:
                result.append(dict(file=path.name, error=str(exc)))
    return result


def build_ids():
    result = {}
    for name in ("Shadowrun.exe", "xlive.dll"):
        path = GAME / name
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                if stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    result[name] = hashlib.file_digest(f, "sha256").hexdigest()
        except OSError as exc:
            result[name] = str(exc)
    return result


def evidence():
    base = ["journalctl", "--utc", "--no-pager", "--since", "24 hours ago",
            "-o", "short-iso-precise", "--case-sensitive=no"]
    usage = shutil.disk_usage(GAME if GAME.is_dir() else "/")
    return dict(public_journal=log(base + ["-u", UNIT, "--grep", ERROR, "-n", "160"], 160),
                public_journal_tail=log(["journalctl", "--utc", "--no-pager", "-u", UNIT,
                                        "--since", "24 hours ago", "-o", "short-iso-precise", "-n", "40"], 40),
                kernel_events=log(base + ["_TRANSPORT=kernel", "--grep", KERNEL_ERROR, "-n", "45"], 45),
                core_inventory=log(["coredumpctl", "--no-pager", "--since", "24 hours ago",
                                    "list", "COREDUMP_UNIT=" + UNIT], 20),
                boot_history=log(["journalctl", "--list-boots", "-n", "3", "--no-pager"], 4),
                disk_free_bytes=usage.free, game_directory_exists=GAME.is_dir(),
                public_build_sha256=build_ids(), native_files=recent_files())


def choose(snap, match):
    state = snap["unit"]
    if state.get("LoadState") != "loaded" or state.get("query_error"):
        return None, "Public unit unavailable or could not be inspected"
    status = state.get("ActiveState")
    if status in ("inactive", "failed") and not snap["games"]:
        return "start", "Public unit is down"
    if status != "active":
        return None, "Public service is already transitioning or in an unexpected state"
    if snap["ready"] and snap["directory"]["public_entries"][0]["players"] > 0:
        return None, "Public server is already listed with players"
    if match["error"] or match["active"]:
        return None, "Deferred public restart because ranked activity is present or could not be checked"
    return "restart", "Requested restart of the active public unit"


def save(path, obj):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(obj, indent=2), encoding="utf8")
    os.replace(temp, path)


def read_latest():
    paths = sorted(STORE.glob("incident-*.json"), reverse=True)
    return json.loads(paths[0].read_text()) if paths else None


def game_ids(snap):
    return {(p["pid"], p["start_ticks"]) for p in snap["games"]}


def main(mode):
    if os.geteuid() != 0:
        raise RuntimeError("Run with the existing VPS administrator SSH login")
    if mode == "check":
        report = read_latest()
        return dict(mode=mode, last_recovery=report, current=snapshot())
    if mode != "recover":
        raise ValueError("Invalid mode")
    os.umask(0o077)
    STORE.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = STORE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise RuntimeError("Recovery report directory must be root-owned and private")
    with (STORE / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(mode=mode, outcome="Another recovery is running. Use 2-CHECK-ONLY.cmd.", current=snapshot())
        path = STORE / ("incident-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ-")
                        + uuid.uuid4().hex[:8] + ".json")
        before = snapshot()
        report = dict(mode=mode, unit=UNIT, before=before, evidence=evidence(), phase="evidence saved")
        save(path, report)
        live = snapshot()
        active = ranked()
        action, why = choose(live, active)
        if (action == "restart" and live["ready"] and
            (before["unit"].get("InvocationID") != live["unit"].get("InvocationID") or
             game_ids(live) != game_ids(before))):
            action, why = None, "The service recovered during evidence collection"
        report.update(pre_action=live, ranked_at_decision=active, action=action, reason=why,
                      phase="decision saved")
        save(path, report)
        if action:
            if live["unit"].get("Result") == "start-limit-hit":
                rc, _, err = run(["systemctl", "reset-failed", UNIT])
                report["reset_failed"] = dict(exit_code=rc, detail=err)
            rc, out, err = run(["systemctl", "--no-block", action, UNIT])
            report.update(command=dict(exit_code=rc, detail=err or out), phase="command returned")
            save(path, report)
        current = snapshot()
        if action and report["command"]["exit_code"] == 0:
            deadline = time.monotonic() + 75
            previous = None
            while True:
                ids = game_ids(current)
                fresh = bool(ids) and ids.isdisjoint(game_ids(live))
                if current["ready"] and fresh and ids == previous:
                    report["verified_new_process_and_listing"] = True
                    break
                if time.monotonic() >= deadline:
                    break
                previous = ids if current["ready"] and fresh else None
                time.sleep(3)
                current = snapshot()
        report.update(after=current, phase="complete", completed_utc=utc())
        report["outcome"] = (why if not action else
                             "New public game process owns UDP 1000 and is listed in the directory"
                             if report.get("verified_new_process_and_listing") else
                             "Recovery command failed" if report["command"]["exit_code"] else
                             "Recovery requested; readiness was not confirmed within the check window")
        if action:
            report["journal_after_request"] = log(["journalctl", "--utc", "--no-pager", "-u", UNIT, "-o",
                                                  "short-iso-precise", "--since", live["utc"], "-n", "50",
                                                  "--grep", ERROR, "--case-sensitive=no"], 50)
        save(path, report)
        return report


if __name__ == "__main__":
    try:
        print(json.dumps(main(sys.argv[1])))
    except Exception as exc:
        print(json.dumps(dict(error=type(exc).__name__ + ": " + str(exc))))
        sys.exit(1)
