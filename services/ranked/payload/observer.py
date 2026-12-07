#!/usr/bin/env python3
"""RS1: read-only, best-effort native result observations; never awards ranks."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import struct
import subprocess
import sys
import tarfile
import time
import uuid

VERSION = "RS1"
SERVICE = "shadowrun-dedicated.service"
GAME_DIR = Path("/opt/shadowrun-dedicated/game")
OUTPUT_ROOT = Path("/tmp")
LOCK_PATH = Path("/run/lock/shadowrun-rr1.lock")
EXE_HASH = "c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567"
SERVER_EXE_HASH = "0744afeb29d25a62cc6db9e02927851255ae9a723d0b6cadd53a9eb28c001b1a"
# Exact verified variants only. They differ at three string-pointer operands;
# image layout and all native result/roster code used here are unchanged.
EXE_HASHES = (EXE_HASH, SERVER_EXE_HASH)
DLL_HASH = "81046d67371ef4ba3a7a9777534476484365ff8204ee670df3a4acc42b2fcd4e"
IMAGE_SIZE = 0x18B8000
MODES = {0xB486B4: "DeathMatch", 0xB489A4: "Extraction", 0xB48C84: "CTF"}
SIGNATURES = {
    0x35FFF7: bytes.fromhex("8b96f80400008997400100008b86600400008987f40000008b8e70040000898ff8000000d9866c040000d99ffc0000008b966804"),
    0x3600AD: bytes.fromhex("f30f2a8e00050000f30f118f100100008b9604050000899714010000f30f2a8e0c050000f30f2a9608050000f30f5ac9f20f5ec8f30f5ad2f20f58caf20f5ac9f30f118f180100008b86100500008987"),
    0x36011D: bytes.fromhex("8b96280500000396200500008b6c242489972c0100008b862405000003861c0500008b5c24388987280100008b8e30050000038e2c050000898f30010000f30f2a8e34050000f30f5ac9f20f5ec8f20f5ac1f30f1187340100008b963c0500008997380100008b864005000089873c010000f30f2a8644050000f30f118744010000"),
    0x37BFC6: bytes.fromhex("8b81e80400000381e40400000381e00400000381dc0400000381d80400000381d40400000381d00400000381c80400000381c40400000381c00400000381bc0400000381b80400000381b40400000381b00400000381ac0400000381a80400000381a40400000381a004000003819c04000003819804000003819404000003819004000003818c040000038188040000038184040000c20400"),
    0x80A20: bytes.fromhex("83ec0853558bd98b4304568b3033"),
    0x35FCEE: bytes.fromhex("80be1a02000000"),
    0x23D950: bytes.fromhex("8b81280e00008b400883c008c3"),
    0x3166D2: bytes.fromhex("8b705483c0603bf0"),
    0x350630: bytes.fromhex("8b4424048981c8020000c20400"),
    0x11FBF0: bytes.fromhex("8b4424048b10895154c20400"),
    0x280CD0: bytes.fromhex("8d81b80f0000c3"),
    0x353E40: bytes.fromhex("8b4424048b91b800000089108b91bc000000895004"),
    0x357F92: bytes.fromhex("8b43508985c80000008a4b54888dc50000008a53558895c4000000"),
}


class InvalidSample(Exception):
    pass


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def u32(data, offset=0):
    return struct.unpack_from("<I", data, offset)[0]


def clean_text(value):
    return "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in value)


def utf16(data):
    end = next((i for i in range(0, len(data), 2) if data[i:i+2] == b"\0\0"), len(data))
    return clean_text(data[:end].decode("utf-16-le", errors="replace"))


def start_ticks(pid, proc=Path("/proc")):
    # comm can contain spaces/parentheses; field 22 follows the last closing ')'.
    return int((proc / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[19])


def is_dedicated(cmdline):
    args = [x.decode("utf-8", "replace") for x in cmdline.split(b"\0") if x]
    if not args:
        return False
    executable = re.split(r"[\\/]", args[0])[-1].lower()
    return executable == "shadowrun.exe" and "-dedicated" in [a.lower() for a in args[1:]]


def find_pid(proc=Path("/proc"), cgroup_root=Path("/sys/fs/cgroup")):
    result = subprocess.run(["systemctl", "show", SERVICE, "--property=ControlGroup", "--value"],
                            capture_output=True, text=True, check=True, timeout=10)
    group = result.stdout.strip()
    if not group.startswith("/") or ".." in Path(group).parts or group == "/":
        raise RuntimeError("Dedicated service has no valid cgroup. Start the existing service first.")
    root = cgroup_root / group.lstrip("/")
    # Ubuntu 24.04 uses unified cgroup v2. Include nested service cgroups.
    files = [root / "cgroup.procs"] + list(root.glob("**/cgroup.procs"))
    pids = set()
    for file in set(files):
        pids.update(int(v) for v in file.read_text().split())
    matches = []
    for pid in sorted(pids):
        try:
            if is_dedicated((proc / str(pid) / "cmdline").read_bytes()):
                matches.append(pid)
        except (FileNotFoundError, ProcessLookupError):
            pass
    if len(matches) != 1:
        raise RuntimeError(f"Expected one dedicated game in {SERVICE}; found {matches}. No memory opened.")
    return matches[0], group


def mappings(pid):
    result = []
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        parts = line.split(None, 5)
        lo, hi = (int(v, 16) for v in parts[0].split("-"))
        result.append((lo, hi, parts[1], int(parts[2], 16), parts[5] if len(parts) > 5 else ""))
    return result


def image_base(maps, name):
    candidates = {lo for lo, hi, perms, offset, path in maps
                  if path.rsplit("/", 1)[-1].lower() == name.lower() and offset == 0 and "r" in perms}
    if len(candidates) != 1:
        raise RuntimeError(f"Expected one mapped {name} header, found {len(candidates)}. No address guessing.")
    return candidates.pop()


def verify_file(path, expected):
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    accepted = (expected,) if isinstance(expected, str) else tuple(expected)
    if actual not in accepted:
        raise RuntimeError(f"{path.name} does not match the accepted build. Expected {' or '.join(accepted)}; got {actual}.")
    return actual


class Memory:
    def __init__(self, pid):
        self.pid = pid
        self.ticks = start_ticks(pid)
        self.fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY | os.O_CLOEXEC)

    def alive(self):
        return start_ticks(self.pid) == self.ticks

    def read(self, address, size):
        if not 0x10000 <= address < 0x100000000 or not 0 < size <= 4096 or address + size > 0x100000000:
            raise InvalidSample("address_bounds")
        try:
            value = os.pread(self.fd, size, address)
        except OSError as exc:
            raise InvalidSample("unreadable_memory") from exc
        if len(value) != size:
            raise InvalidSample("short_read")
        return value

    def close(self):
        os.close(self.fd)


def validate_image(mem, base):
    header = mem.read(base, 64)
    if header[:2] != b"MZ":
        raise RuntimeError("Mapped executable does not have an MZ header.")
    pe_offset = u32(header, 0x3C)
    if not 64 <= pe_offset < 4096:
        raise RuntimeError("Mapped PE header offset is unexpected.")
    pe = mem.read(base + pe_offset, 96)
    if pe[:4] != b"PE\0\0" or pe[4:6] != b"\x4c\x01" or pe[24:26] != b"\x0b\x01" or u32(pe, 80) != IMAGE_SIZE:
        raise RuntimeError("Mapped executable is not the expected 32-bit image layout.")
    for rva, expected in SIGNATURES.items():
        if mem.read(base + rva, len(expected)) != expected:
            raise RuntimeError(f"Native code signature mismatch at RVA {rva:08x}. Capture refused.")


class Reader:
    def __init__(self, mem, base):
        self.mem, self.base = mem, base

    def read(self, address, size):
        return self.mem.read(address, size)

    def word(self, address):
        return u32(self.read(address, 4))

    def roster(self, manager):
        owner = self.word(manager + 0xE28)
        collection = self.word(owner + 8) + 8
        end = collection + 0x60
        node = self.word(collection + 0x54)
        seen, players = set(), []
        while node != end:
            if node in seen or len(seen) >= 16:
                raise InvalidSample("roster_cycle_or_limit")
            seen.add(node)
            link = self.read(node + 0x50, 8)
            user, next_node = u32(link), u32(link, 4)
            value = self.read(user, 0x190)
            if u32(value) != self.base + 0xB3E2D8:
                raise InvalidSample("unknown_gameuser")
            xuid = struct.unpack_from("<Q", value, 0xA0)[0]
            players.append({"player_id_hex": f"{xuid:016x}", "name": utf16(value[0xF4:0x134]),
                            "team_raw": u32(value, 0x18C)})
            if self.read(node + 0x50, 8) != link:
                raise InvalidSample("roster_link_changed")
            node = next_node
        return sorted(players, key=lambda p: p["player_id_hex"])

    def teams(self, game):
        pointer, count = u32(game, 0x44), u32(game, 0x48)
        if count > 16:
            raise InvalidSample("team_count_limit")
        handles = self.read(pointer, count * 4) if count else b""
        rows = []
        for index in range(count):
            handle = u32(handles, index * 4)
            entry = self.base + 0xDE8CF0 + (handle & 0xFFFF) * 8
            slot = self.read(entry, 8)
            obj, generation = u32(slot), u32(slot, 4)
            if generation != handle:
                raise InvalidSample("stale_team_handle")
            team = self.read(obj, 0x58)
            if not self.base <= u32(team) < self.base + IMAGE_SIZE:
                raise InvalidSample("unknown_team_vtable")
            rows.append({"index": index, "team_id_raw": u32(team, 0x2C),
                         "score_raw": struct.unpack_from("<i", team, 0x54)[0]})
            if self.read(entry, 8) != slot:
                raise InvalidSample("team_handle_changed")
        if count and self.read(pointer, count * 4) != handles:
            raise InvalidSample("team_list_changed")
        return rows

    def once(self):
        manager = self.base + 0x153E520
        state = self.word(manager + 0x68)
        if state != 7:
            return {"status": "not_in_native_session", "manager_state_raw": state}
        pointer = self.word(self.base + 0xE7905C)
        if not pointer:
            return {"status": "no_game_type", "manager_state_raw": state}
        game = self.read(pointer, 0x2CC)
        mode = MODES.get(u32(game) - self.base)
        if mode is None:
            raise InvalidSample("unknown_game_type")
        session = self.read(manager + 0xFB8, 0xC8)
        path_ptr = self.word(self.base + 0x153F4F0)
        map_path = clean_text(self.read(path_ptr, 260).split(b"\0", 1)[0].decode("utf-8", "replace")) if path_ptr else ""
        result = {
            "status": "observed", "manager_state_raw": state, "mode": mode, "map_path": map_path,
            "native_game_id_bytes_hex": session[0xB8:0xC8].hex(),
            "round_counter_raw": u32(game, 0xC8), "session_round_counter_raw": u32(session, 0x50),
            "phase_raw": u32(game, 0xA8), "winner_team_raw": u32(game, 0x2C8),
            "game_flag_c4_raw": game[0xC4], "game_flag_c5_raw": game[0xC5],
            "session_flag_54_raw": session[0x54], "session_flag_55_raw": session[0x55],
            "teams": self.teams(game), "players": self.roster(manager),
        }
        ids = [p["player_id_hex"] for p in result["players"]]
        result["roster_ids_unique_nonzero"] = "0000000000000000" not in ids and len(ids) == len(set(ids))
        if self.word(manager + 0x68) != state or self.word(self.base + 0xE7905C) != pointer:
            raise InvalidSample("session_changed")
        return result

    def stable(self):
        # Equality reduces torn reads, but is not a lock/transaction or proof of finality.
        first, second = self.once(), self.once()
        if first != second:
            raise InvalidSample("snapshot_changed")
        return second


class ScoreboardReader(Reader):
    def once(self):
        from scoreboard import collect
        before = super().once()
        if before["status"] != "observed":
            return before
        pointer = self.word(self.base + 0xE7905C)
        game = self.read(pointer, 0x390)
        stats = collect(self, game, before["players"])
        after = super().once()
        if before != after or self.word(self.base + 0xE7905C) != pointer:
            raise InvalidSample("scoreboard_context_changed")
        before["scoreboard"] = stats
        return before


def open_exclusive(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


def write_json(path, value):
    with open_exclusive(path) as out:
        json.dump(value, out, indent=2, ensure_ascii=False)
        out.write("\n")


def run(args):
    if os.geteuid() != 0:
        raise RuntimeError("Run this collector as root on the VPS; it only reads game memory.")
    # Open an existing root-owned lock without following symlinks. No system setting changes.
    lock_fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        raise RuntimeError("Another RS1 collector is running. Finish it before starting a new capture.")
    folder = OUTPUT_ROOT / f"shadowrun-rs1-{args.run_id}"
    archive = folder.with_suffix(".tar.gz")
    if folder.exists() or archive.exists():
        os.close(lock_fd)
        raise RuntimeError("This run ID already exists. Use a new run ID; existing captures are preserved.")
    folder.mkdir(mode=0o700)
    metadata = {"schema": "shadowrun.rs1.observation.v1", "version": VERSION, "run_id": args.run_id,
                "started_utc": utc(), "authoritative_results": False, "rank_updates": False,
                "interval_seconds": args.interval, "maximum_seconds": args.seconds,
                "consistency": "two_equal_reads_without_native_lock; transitions may be missed"}
    mem = None
    stop = []
    old_handlers = {}
    counts = {"accepted_samples": 0, "observed_samples": 0, "events": 0, "rejected_samples": 0}
    rejected = {}
    exit_code = 0
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        old_handlers[sig] = signal.signal(sig, lambda number, frame: stop.append(signal.Signals(number).name))
    try:
        pid, group = find_pid()
        discovered_ticks = start_ticks(pid)
        maps = mappings(pid)
        base = image_base(maps, "shadowrun.exe")
        # Verify the actual mapped paths too, not merely a similarly named installation.
        expected_paths = {"shadowrun.exe": (GAME_DIR / "shadowrun.exe", EXE_HASHES),
                          "xlive.dll": (GAME_DIR / "xlive.dll", DLL_HASH)}
        hashes = {}
        for name, (expected_path, digest) in expected_paths.items():
            paths = {Path(path) for lo, hi, perms, offset, path in maps if path.rsplit("/", 1)[-1].lower() == name}
            if len(paths) != 1 or next(iter(paths)).resolve().parent != expected_path.parent.resolve():
                raise RuntimeError(f"Mapped {name} is missing, ambiguous, or outside the expected installation.")
            hashes[name] = verify_file(next(iter(paths)), digest)
        mem = Memory(pid)
        if mem.ticks != discovered_ticks:
            raise RuntimeError("Dedicated process changed during validation. Capture refused.")
        validate_image(mem, base)
        if args.stop_on_enter and not sys.stdin.isatty():
            raise RuntimeError("--stop-on-enter requires a terminal. Use ssh -t, or omit this option.")
        metadata.update({"pid": pid, "process_start_ticks": mem.ticks,
                         "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                         "service": SERVICE, "control_group": group, "image_base_hex": f"{base:08x}", "sha256": hashes})
        reader = ScoreboardReader(mem, base)
        began, last_event = time.monotonic(), -1e9
        previous = None
        stop_key = "Enter" if args.stop_on_enter else "Ctrl+C once"
        print(f"RS1 collecting. Play a few rounds, then return here and press {stop_key}.", flush=True)
        print("The game continues running. Maximum capture: %.0f minutes." % (args.seconds / 60), flush=True)
        with open_exclusive(folder / "observations.jsonl") as out:
            while not stop and time.monotonic() - began < args.seconds:
                if args.stop_on_enter and select.select([sys.stdin], [], [], 0)[0]:
                    os.read(sys.stdin.fileno(), 1024)
                    stop.append("operator_enter_or_terminal_eof")
                    break
                if not mem.alive():
                    raise RuntimeError("Dedicated process changed. Capture stopped; no replacement process was followed.")
                now = time.monotonic()
                try:
                    sample = reader.stable()
                    counts["accepted_samples"] += 1
                    if sample["status"] == "observed":
                        counts["observed_samples"] += 1
                    changed = [key for key in sample if previous is None or sample[key] != previous.get(key)]
                    if sample != previous or now - last_event >= 5:
                        event = {"sequence": counts["events"] + 1, "utc": utc(),
                                 "elapsed_seconds": round(now - began, 3),
                                 "kind": "observation" if sample != previous else "heartbeat",
                                 "changed_fields": changed, "snapshot": sample}
                        out.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
                        out.flush()
                        counts["events"] += 1
                        last_event = now
                        if previous is None or any(k != "scoreboard" for k in changed):
                            print(f"{event['utc']} {sample['status']} round={sample.get('round_counter_raw', '-')} "
                                  f"phase={sample.get('phase_raw', '-')} winner(raw)={sample.get('winner_team_raw', '-')} "
                                  f"players={len(sample.get('players', []))}", flush=True)
                        previous = sample
                except InvalidSample as exc:
                    reason = str(exc)
                    rejected[reason] = rejected.get(reason, 0) + 1
                    counts["rejected_samples"] += 1
                    if counts["rejected_samples"] == 1 or counts["rejected_samples"] % 150 == 0:
                        print(f"Skipping a transitional/unreadable sample ({reason}); total skipped={counts['rejected_samples']}.", flush=True)
                time.sleep(max(0, args.interval - (time.monotonic() - now)))
        metadata["stop_reason"] = stop[0] if stop else "time_limit"
        if not counts["observed_samples"]:
            metadata["error"] = "No valid in-session observations; this capture cannot validate result fields."
            exit_code = 1
    except Exception as exc:
        metadata["error"] = f"{type(exc).__name__}: {exc}"
        metadata["stop_reason"] = "error"
        print("RS1 stopped: " + metadata["error"], file=sys.stderr, flush=True)
        exit_code = 1
    finally:
        if mem is not None:
            mem.close()
        metadata.update(counts)
        metadata.update({"finished_utc": utc(), "rejected_reasons": rejected})
        write_json(folder / "capture.json", metadata)
        # Always produce an inspectable report, including partial/error captures.
        try:
            from scoreboard_report import write_report
            write_report(folder)
        except Exception as exc:
            write_json(folder / "REPORT-ERROR.json", {"error": f"{type(exc).__name__}: {exc}"})
            exit_code = 1
        with open_exclusive(folder / "READ-ME.txt") as out:
            out.write("RS1 native result observations, not final ranked results.\n"
                      "No Elo, backend writes, game memory writes, debugger attach, process pause, or service restart.\n"
                      "Two identical reads reduce races but cannot guarantee an atomic snapshot.\n"
                      "Scoreboard values require live comparison; never award ranks from this file.\n"
                      "Contains player names and native player IDs. No auth tokens or environment variables are collected.\n")
        archive_fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(archive_fd, "wb") as binary:
            with tarfile.open(fileobj=binary, mode="w:gz") as tar:
                tar.add(folder, arcname=folder.name)
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
        os.close(lock_fd)
    print(f"DONE: {archive}", flush=True)
    print(f"Accepted={counts['accepted_samples']}, in-session={counts['observed_samples']}, skipped={counts['rejected_samples']}", flush=True)
    return exit_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", default=uuid.uuid4().hex)
    parser.add_argument("--seconds", type=float, default=1800)
    parser.add_argument("--interval", type=float, default=0.2)
    parser.add_argument("--stop-on-enter", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{32}", args.run_id):
        parser.error("run-id must be 32 lowercase hexadecimal characters")
    if not 10 <= args.seconds <= 7200 or not 0.1 <= args.interval <= 5:
        parser.error("seconds must be 10..7200 and interval 0.1..5")
    try:
        return run(args)
    except Exception as exc:
        print(f"RS1 could not start: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.modules["observer"] = sys.modules[__name__]
    sys.exit(main())
