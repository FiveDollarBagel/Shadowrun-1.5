"""Usage: python verify_hud.py path/to/installed/release/Resources

Reads the five HUD archives using the exact internal paths from HD UI contributor's Filepaths.txt.
"""
import hashlib
from pathlib import Path
import struct
import sys

kit = Path(__file__).resolve().parent
resources = Path(sys.argv[1])
paths = (kit/'hud-members.txt').read_text().splitlines()
seen = set()
for line in filter(None, (s.strip() for s in paths)):
    prefix, base, layout, *member = line.split('\\')
    assert (prefix,base) == ('extracted','base')
    name = '\\'.join(member).encode('ascii')
    toc = (resources/(layout+'.toc')).read_bytes()
    assert toc.count(name) == 1
    start = toc.index(name)
    length, offset, _, chars, flag = struct.unpack_from('<IIQHB',toc,start-19)
    assert chars == len(name) and flag == 0
    with (resources/(layout+'.data')).open('rb') as archive:
        archive.seek(offset)
        actual = archive.read(length)
    raw = (kit/'Payload/Textures'/member[-1]).read_bytes()
    assert actual == raw, (layout,member[-1])
    print(layout, member[-1], hashlib.sha256(raw).hexdigest())
    seen.add((layout,member[-1]))
assert seen == {(layout, member) for layout in ('360wide','600mouse','600wide','720wide','720widemouse')
                for member in ('bars.texture{himip}','ramps.texture{himip}')}
