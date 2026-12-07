"""Optional telemetry imported by a ranked capture only after a stable gameplay sample."""
import json
import os
import re
import struct
import tempfile
import time
from pathlib import Path

ROOT = Path('/var/lib/shadowrun-ranked-webfeed/races')
RACES = ('Human', 'Dwarf', 'Elf', 'Troll')
VALID_ID = re.compile(r'[a-f0-9]{32}')


def read_selections(capture, game):
    base, memory = capture.base, capture.mem
    def word(address):
        return struct.unpack('<I', memory.read(address, 4))[0]

    manager = base + 0x153e520
    mode = word(base + 0xe7905c)
    if not mode or word(manager + 0x68) != 7 or word(mode + 0xa8) != 3:
        return {}
    native = game['native_game_id_bytes_hex']
    if memory.read(manager + 0xfb8 + 0xb8, 16).hex() != native:
        return {}
    first, last = struct.unpack('<II', memory.read(mode + 0x25c, 8))
    if not first or not 4 <= last-first <= 64 or (last-first) % 4:
        return {}
    definitions = struct.unpack('<' + 'I' * ((last-first)//4), memory.read(first, last-first))
    state = word(word(manager+0xe28)+8)
    node, end = word(state+0x5c), state+0x68
    seen, result = set(), {}
    expected = {p['player_id_hex']:p['team_raw'] for p in game['players']}
    assigned = {p['player_id_hex']:p['team'] for p in capture.meta['assignment']['roster']['players']}
    if len(expected) != len(game['players']):
        return {}
    while node != end:
        if node in seen or len(seen) >= 16:
            return {}
        seen.add(node)
        user, node = struct.unpack('<II', memory.read(node+0x50, 8))
        raw = memory.read(user, 0x1d8)
        vt, = struct.unpack_from('<I', raw)
        uid = '%016x' % struct.unpack_from('<Q', raw, 0xa0)[0]
        team, id_type = struct.unpack_from('<II', raw, 0x18c)
        rid, = struct.unpack_from('<I', raw, 0x1d4)
        if (vt != base+0xb3e2d8 or id_type != base+0xb3a73c or team not in (0,1)
                or uid in result or assigned.get(uid) != team or expected.get(uid) != team):
            continue
        if rid >= len(definitions) or word(definitions[rid]) != base+0xb48404:
            continue
        definition = definitions[rid]
        # Same decoded wide display-name pointer copied by the retail race menu.
        result[uid] = {'team':team, 'selectionId':rid, 'race':None}
        address = word(definition+0x38) ^ 0xaaaaaaaa
        if not 0x10000 <= address <= 0xfffeffff or address % 2:
            continue
        try:
            label = bytearray()
            for index in range(80):
                unit = memory.read(address+2*index, 2)
                if unit == bytes(2):
                    break
                label.extend(unit)
            else:
                continue
            text = label.decode('utf-16le')
        except Exception:
            # An unloaded display name should not discard the verified selection ID.
            continue
        text = re.sub(r'([a-z])([A-Z])',lambda m:m[1]+' '+m[2],text)
        words = re.findall(r'[a-z]+', text.casefold())
        matches = [name for name in RACES if name.lower() in words]
        if len(matches)==1:
            result[uid]['race']=matches[0]
    if (word(base+0xe7905c) != mode or word(mode+0xa8) != 3
            or memory.read(manager+0x1070, 16).hex() != native):
        return {}
    return result


def store(capture, game, rows, root):
    run, native = capture.meta['run_id'], game['native_game_id_bytes_hex']
    if not VALID_ID.fullmatch(run) or not VALID_ID.fullmatch(native) or native == '0'*32:
        return
    folder = root/run
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder/(native+'.json')
    doc = json.loads(path.read_bytes()) if path.exists() else {'run':run, 'native':native,'players':{},
             'map_path':game.get('map_path'), 'mode':game.get('mode'), 'firstObserved':time.time()}
    if (doc['run'],doc['native']) != (run,native):
        raise ValueError('Unexpected race capture identity')
    updated = False
    for uid, sample in rows.items():
        player = doc['players'].setdefault(uid, {'team':sample['team'],'selections':[]})
        if player['team'] != sample['team']:
            continue
        selection = {'id':sample['selectionId'], 'race':sample['race']}
        if selection not in player['selections']:
            player['selections'].append(selection)
            updated = True
    if updated:
        fd, name = tempfile.mkstemp(dir=folder)
        try:
            with os.fdopen(fd,'w') as stream:
                json.dump(doc,stream,separators=(',',':'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name,path)
            directory=os.open(folder,os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(name).unlink(missing_ok=True)


def observe(capture, game, root=ROOT):
    if game.get('status') != 'observed' or game.get('phase_raw') != 3:
        return
    now = time.monotonic()
    native = game.get('native_game_id_bytes_hex')
    previous, after = getattr(capture,'_next_race_sample',(None,0))
    if previous == native and now < after:
        return
    capture._next_race_sample = (native,now+3)
    rows = read_selections(capture, game)
    if not rows:
        return
    token = (game['native_game_id_bytes_hex'], rows)
    if getattr(capture,'_written_races',None) == token:
        return
    if rows == read_selections(capture, game):
        store(capture, game, rows, root)
        capture._written_races = token
