"""V2 bot-to-worker request: native roster unchanged, validated presentation/map metadata."""
from account_envelope import make_envelope,checked_envelope
from queue_core import require
import map_catalog
SCHEMA='shadowrun.rl2.queue-request.v1'
def make(assignment,links,settings):
 return {'schema':SCHEMA,'linked':make_envelope(assignment,links),'match_settings':map_catalog.settings(settings)}
def checked(value):
 require(isinstance(value,dict) and set(value)=={'schema','linked','match_settings'} and value['schema']==SCHEMA,'Invalid queue request')
 a,links=checked_envelope(value['linked']);return a,links,map_catalog.settings(value['match_settings'])
