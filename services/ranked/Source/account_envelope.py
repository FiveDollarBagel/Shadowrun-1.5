"""Bind Discord participants to the exact native roster without changing it."""
from live_bridge import checked_assignment
from queue_core import require
from account_links import valid_links
SCHEMA='shadowrun.rq7.linked-assignment.v1'

def checked_envelope(value):
    require(isinstance(value,dict) and set(value)=={'schema','assignment','account_links'}
            and value['schema']==SCHEMA,'Invalid linked assignment')
    a=checked_assignment(value['assignment']);links=value['account_links']
    require(valid_links(links) and len(links)==len(a['roster']['players']) and set(links.values())==
            {p['player_id_hex'] for p in a['roster']['players']},'Discord links do not match native roster')
    return a,links

def make_envelope(a,links):
    value={'schema':SCHEMA,'assignment':a,'account_links':links}
    checked_envelope(value);return value

def verify_envelope(a,links,authoritative):
    checked_envelope(make_envelope(a,links))
    require(all(authoritative.get(d)==p for d,p in links.items()),
            'One or more Discord/game links could not be verified')
