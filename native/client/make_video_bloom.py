"""Build a Bloom spinner in the game's Advanced Video scene."""
import struct
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXPECTED = 'cb9b0a028b13a2719ed04d573b73df5b7012a96258e7f4637a5ff8e1a53ca8a5'

def build(source):
    if sha256(source).hexdigest() != EXPECTED:
        raise ValueError('Unexpected Advanced Video resource')
    count = struct.unpack_from('>H', source, 18)[0]
    sections = {}
    for i in range(count):
        tag, offset, size = struct.unpack_from('>4sII', source, 20+12*i)
        sections[tag] = bytearray(source[offset:offset+size])
    strings, vectors, data = (sections[tag] for tag in (b'STRN', b'VECT', b'DATA'))
    names = ['']
    pos = 0
    while pos < len(strings):
        length = 2*struct.unpack_from('>H', strings, pos)[0]
        names.append(strings[pos+2:pos+2+length].decode('utf-16be'))
        pos += 2+length
    def key(name):
        if name not in names:
            names.append(name)
            strings.extend(struct.pack('>H',len(name))+name.encode('utf-16be'))
        return struct.pack('>H',names.index(name))
    def row(name):
        return data.index(key(name)+struct.pack('>ff',720,34))
    def links(name,up,down):
        start = data.index(key('SR_spinner_settings'),row(name)+14,row(name)+28)+2
        data[start:start+4] = key(up)+key(down)
    # Copy a visible two-choice list. Each geometry and navigation field belongs to
    # this control, including its own vector so moving VSync does not move Bloom.
    start = row('ListVSync')-8
    end = row('ListAliasing')-8
    spinner = data[start:end]
    assert len(spinner)==46 and spinner[:8]==data[end:end+8]
    spinner[8:10] = key('ListHighDR_1')
    pos = spinner.index(key('SR_spinner_settings'))+2
    spinner[pos:pos+6] = key('ListAliasing')+key('ListVSync')+key('Bloom')
    spinner[-2:] = key('Off\r\nOn\r\n')
    vsync_vector = len(vectors)//12
    _,new_y,_ = struct.unpack_from('>fff',vectors,12*2)
    x,_,z = struct.unpack_from('>fff',vectors,12*4)
    vectors.extend(struct.pack('>fff',x,new_y,z))
    struct.pack_into('>I',data,row('ListVSync')+10,vsync_vector)
    struct.pack_into('>f',vectors,12*3+4,446.0)
    help_box = data.index(key('txt_help')+struct.pack('>ffI',600,128,3))
    struct.pack_into('>f',data,help_box+6,96.0)
    links('ListVSync','ListHighDR_1','ListModels')
    links('ListAliasing','ListShadows','ListHighDR_1')
    links('ListModels','ListVSync','ListTextures')
    root_children = data.index(key('XuiLabel')+bytes.fromhex('01 0007 1a'))-4
    assert struct.unpack_from('>I',data,root_children)[0]==14
    # Native focus selects help by row ID. The existing, unused HDR help frame
    # ListHighDR_1 has its own text and visibility track in both game skins.
    struct.pack_into('>I',data,root_children,15)
    data[start:start] = spinner
    # All six native rows fade in. Reveal Bloom after AA and before VSync.
    track_header=struct.pack('>I3sI',1,b'\x01\x03\x06',3)
    vsync_track=data.index(key('ListVSync')+track_header)
    track=bytearray(data[vsync_track:vsync_track+49])
    track[:2]=key('ListHighDR_1')
    assert struct.unpack_from('>I',track,25)[0]==52
    struct.pack_into('>I',track,25,51)
    track_count=data.index(key('stop')+struct.pack('>IBH',60,1,0))+9
    assert struct.unpack_from('>I',data,track_count)[0]==13
    struct.pack_into('>I',data,track_count,14)
    data.extend(track)
    out=bytearray(source[:20+count*12])
    for i,(tag,part) in enumerate(sections.items()):
        struct.pack_into('>4sII',out,20+12*i,tag,len(out),len(part))
        out.extend(part)
    struct.pack_into('>I',out,14,len(out))
    return bytes(out)

if __name__=='__main__':
    blob=build((ROOT/'video_advanced.xur').read_bytes())
    (ROOT/'video_bloom_assets.inc').write_text('static const BYTE video_scene_advanced[]={'+','.join(f'0x{x:02x}' for x in blob)+'};\n')
    print('Advanced Video scene',len(blob),sha256(blob).hexdigest())
