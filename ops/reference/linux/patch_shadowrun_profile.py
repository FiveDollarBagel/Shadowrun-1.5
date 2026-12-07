#!/usr/bin/env python3
from pathlib import Path
import hashlib
import sys

ORIGINAL_SHA = "c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567"
PATCHED_SHA = "0744afeb29d25a62cc6db9e02927851255ae9a723d0b6cadd53a9eb28c001b1a"
OFFSETS = (0x2F13A2, 0x2F1C96, 0x2F1CBA)
OLD = bytes.fromhex("68 14 21 f4 00")
NEW = bytes.fromhex("68 16 21 f4 00")

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/Shadowrun.exe", file=sys.stderr)
        return 2
    p = Path(sys.argv[1])
    if not p.is_file():
        print(f"missing executable: {p}", file=sys.stderr)
        return 2
    before = sha256(p)
    print(f"before sha256: {before}")
    if before == PATCHED_SHA:
        print("already patched; nothing to do")
        return 0
    if before != ORIGINAL_SHA:
        print("refusing to patch: executable hash is not the proven retail original or proven patched build", file=sys.stderr)
        return 1

    backup = p.with_name(p.name + ".pre-profile-fix")
    if not backup.exists():
        backup.write_bytes(p.read_bytes())
        print(f"created backup: {backup}")

    data = bytearray(p.read_bytes())
    for off in OFFSETS:
        got = bytes(data[off:off+5])
        if got != OLD:
            print(f"refusing to patch: unexpected bytes at 0x{off:X}: {got.hex(' ')}", file=sys.stderr)
            return 1
    for off in OFFSETS:
        data[off:off+5] = NEW
    p.write_bytes(data)

    after = sha256(p)
    print(f"after sha256:  {after}")
    if after != PATCHED_SHA:
        print("patched hash did not match checkpoint hash", file=sys.stderr)
        return 1
    print("profile-string compatibility patch applied successfully")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
