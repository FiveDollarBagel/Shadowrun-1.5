"""Read the retail bank event names, HIRC links and state-action operands."""
from pathlib import Path
import re
import struct

def word(data, offset):
    return struct.unpack_from('<I', data, offset)[0]

def extract(path):
    data = Path(path).read_bytes()
    events = {}
    objects = {}
    for hit in re.finditer(b'STID', data):
        chunk = data[hit.end()+4:hit.end()+4+word(data,hit.end())]
        for name in re.finditer(rb'(?:Play_|Stop_)[A-Za-z0-9_]+\x00', chunk):
            events[name.group()[:-1].decode()] = word(chunk,name.start()-4)
    for hit in re.finditer(b'HIRC', data):
        chunk = data[hit.end()+4:hit.end()+4+word(data,hit.end())]
        pos = 4
        for _ in range(word(chunk,0)):
            tag,size,object_id = struct.unpack_from('<III',chunk,pos)
            assert size >= 4 and pos+8+size <= len(chunk)
            objects[object_id] = (tag,chunk[pos+12:pos+8+size])
            pos += 8+size
        assert pos == len(chunk)
    def actions(name):
        kind, event = objects[events[name]]
        assert kind == 4 and len(event) == 4+4*word(event,0)
        result = []
        for (action_id,) in struct.iter_unpack('<I',event[4:]):
            tag,action = objects[action_id]
            assert tag == 3
            result.append(action)
        return result
    def state_action(name):
        action, = (a for a in actions(name) if word(a,0) == 0x12020)
        assert len(action) == 32 and word(action,20)==8
        return struct.unpack_from('<II',action,24)
    cast = state_action('Play_smoke2D_cast')
    stop = state_action('Play_smoke2D_stop')
    assert cast == (0x36d,0x370) and stop == (0x36d,0x36f)
    for label,ident in ((b'life',cast[0]),(b'dead',cast[1]),(b'alive',stop[1])):
        assert struct.pack('<I',ident)+label+b'\x00' in data
    arm = actions('Play_arm2D')
    stopped = {word(a,4) for a in arm if word(a,0)==0x1010}
    played = {word(a,4) for a in arm if word(a,0)==0x4011}
    assert len(stopped)==2 and stopped <= played
    for name in ['Stop_airSpeed_loop2D','Stop_groundSpeed_loop2D']:
        a, = actions(name)
        sound_id=word(a,4)
        assert objects[sound_id][0] == 2
        assert any(struct.pack('<I',sound_id) in objects[c][1] for c in stopped)
    assert all(word(a,0)!=0x12020 for a in arm)
    return cast,stop
