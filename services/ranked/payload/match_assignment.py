"""RG3 local controller-to-instance roster contract; no queue or rating writes.

Uses RX2 player/team representation. This is a prelaunch roster, not a full
RX2 result authorization: process identity and native match binding come later.
Two-player diagnostics cannot be registered as ranked results by RX2.
"""
import hashlib
import json
import re
from pathlib import Path
import result_inbox as inbox

SCHEMA = 'shadowrun.rg3.roster.v1'

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def validate(value):
    require(isinstance(value, dict) and set(value) == {'schema','mode','players'}, 'Invalid RG3 roster fields')
    require(value['schema'] == SCHEMA and value['mode'] in ('diagnostic','ranked_2v2','ranked','ranked_5v5','ranked_6v6','ranked_7v7','ranked_8v8'), 'Invalid RG3 roster schema/mode')
    count = {'diagnostic': 2, 'ranked_2v2': 4, 'ranked': 8, 'ranked_5v5': 10, 'ranked_6v6': 12, 'ranked_7v7': 14, 'ranked_8v8': 16}[value['mode']]
    players = value['players']
    require(isinstance(players, list) and len(players) == count, 'Wrong number of assigned players')
    require(all(isinstance(p, dict) and set(p) == {'player_id_hex','team'} and inbox.player_id(p.get('player_id_hex'))
                and type(p.get('team')) is int and p['team'] in (0,1) for p in players), 'Invalid assigned account/team')
    require(len({p['player_id_hex'] for p in players}) == count, 'Duplicate assigned account')
    require([sum(p['team']==t for p in players) for t in (0,1)] == [count//2,count//2], 'Assigned teams must be balanced')
    return json.loads(json.dumps(value))

def load(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4096, 'Missing or oversized RG3 roster')
    return validate(inbox.read_json(path))

def make(run_id, roster):
    require(isinstance(run_id,str) and re.fullmatch('[0-9a-f]{32}',run_id), 'Invalid assigned run ID')
    roster = validate(roster)
    return {'schema':'shadowrun.rg3.launch-assignment.v1','run_id':run_id,
            'owner_tag':f'{0x70000000 | (int(run_id[:8],16)&0x0fffffff):08X}',
            'roster':roster,'roster_sha256':hashlib.sha256(inbox.canonical(roster).encode()).hexdigest()}

def checked(a):
    require(isinstance(a,dict) and a == make(a.get('run_id'),a.get('roster')), 'Assignment identity/digest mismatch')
    return a

def wire(a):
    checked(a)
    r = a['roster']
    return 'RG3|'+a['run_id']+'|'+{'diagnostic':'D','ranked_2v2':'P','ranked':'R','ranked_5v5':'F','ranked_6v6':'6','ranked_7v7':'7','ranked_8v8':'8'}[r['mode']]+'|'+','.join(
        p['player_id_hex'].upper()+':'+str(p['team']) for p in r['players'])

def verify_runtime(pid, a, proc=Path('/proc')):
    # Select just the public roster variable; never copy the admission key.
    values = [v.partition(b'=')[2] for v in (proc/str(pid)/'environ').read_bytes().split(b'\0')
              if v.startswith(b'SHADOWRUN_RG3_ASSIGNMENT=')]
    require(values == [wire(a).encode('ascii')], 'Temporary game assignment mismatch')
    return True
