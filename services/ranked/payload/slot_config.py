"""Fixed deployment slots; root assigns one to each immutable run."""
import json,re
from pathlib import Path
PAIRS=((11000,11010),(12000,12010))
def make(mid,index,match_settings=None):
    if not isinstance(mid,str) or not re.fullmatch('[0-9a-f]{32}',mid) or type(index) is not int or not 0<=index<len(PAIRS):raise ValueError('Invalid instance slot')
    result={'schema':'shadowrun.rq5.slot.v1','run_id':mid,'slot':index,'game_port':PAIRS[index][0],
            'secondary_port':PAIRS[index][1],'name':'Ranked '+mid[:8]}
    if match_settings is not None:
        import map_catalog
        result.update(schema='shadowrun.rl2.slot.v1',match_settings=map_catalog.settings(match_settings),name=map_catalog.server_name(match_settings))
    return result
def checked(value,mid):
    if not isinstance(value,dict) or value!=make(mid,value.get('slot'),value.get('match_settings')):raise ValueError('Slot binding mismatch')
    return value
def load(path,mid):
    path=Path(path)
    if path.is_symlink() or path.stat().st_size>2048:raise ValueError('Invalid slot file')
    return checked(json.loads(path.read_text()),mid)
