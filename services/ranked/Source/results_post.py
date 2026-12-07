"""Compact Discord results. Ratings stay full precision in the ledger."""
from decimal import Decimal,ROUND_HALF_UP
import re
from queue_core import require

MAPS={'zigdig':'Dig Site','favela':'Favela','lobby':'Lobby','powerstation':'Power Station','power_station':'Power Station',
      'power station':'Power Station','nervecenter':'Nerve Center','nervecentre':'Nerve Centre',
      'nerve_center':'Nerve Center','nerve_centre':'Nerve Centre','pinnacle':'Pinnacle','temple':'Temple',
      'digsite':'Dig Site','dig_site':'Dig Site','mausoleum':'Mausoleum','mausoleumsmall':'Maelstrom',
      'maelstrom':'Maelstrom','lobbysmall':'Lobby Small','pinnaclesmall':'Pinnacle Small'}

def map_name(path):
    require(isinstance(path,str) and 0<len(path)<1024,'Invalid map path')
    key=path.replace('\\','/').split(':')[0].strip('/').split('/')[0].rsplit('.',1)[0]
    if key.lower() in ('level','world','map'):
        key=path.replace('\\','/').rstrip('/').split('/')[-2]
    value=MAPS.get(key.lower(),key.replace('_',' ').title())
    return re.sub(r'[^\w \-]','',value)[:80] or 'Unknown Map'

def display_map(award):
    label=award.get('map_name')
    if isinstance(label,str) and 0<len(label)<=100 and not any(ord(c)<32 for c in label):
        # Native names contain no mentions; escape Markdown without changing the label.
        return re.sub(r'([*_`~<>])',lambda m: chr(92)+m.group(0),label)
    return map_name(award['map_path'])

def rounded(value):return Decimal(str(value)).quantize(Decimal('.1'),rounding=ROUND_HALF_UP)

def map_and_mode(award):
    label=display_map(award);mode=award.get('game_type')
    # Previously committed awards have no mode field; do not invent one.
    return label+' - '+mode if mode in ('Raid','Extraction','Attrition') else label

def result_model(code,award):
    require(award.get('rank_updates') is True,'No live award to display')
    result=award['receipt']['result'];links={v:k for k,v in award['discord_links'].items()}
    duo=award.get('ranked_format')=='2v2'
    fields=[{'name':'Match Info','value':f"Map: {map_and_mode(award)}\nTimestamp: <t:{award['timestamp']}:f>"}]
    for team,label in ((0,'Team 1 — RNA'),(1,'Team 2 — Lineage')):
        rows=[]
        for p in result['players']:
            if p['team']!=team:continue
            before=rounded(p['rating_before']);after=rounded(p['rating_after'])
            # Displayed arithmetic adds exactly; persisted calculation never rounds.
            delta=after-before
            rows.append(f"<@{links[p['id']]}> ({before:.1f}) → **{delta:+.1f}** → {after:.1f}")
        require(len(rows)==len(result['players'])//2 and len(result['players']) in ((4,) if duo else (8,10,12,14,16)),'Results post has the wrong number of players')
        fields.append({'name':label,'value':'\n'.join(rows)})
    description=''
    if result.get('rating_mode')=='team_result_only_disconnect':
        description=('Win/loss Elo awarded to all eight players. Performance adjustments were skipped '
                     'because a disconnect left incomplete final stats.')
    elif result.get('rating_mode')=='retained_stats_disconnect_v1':
        description=('Win/loss and performance Elo awarded to all eight players. '
                     'Verified final stats retained by the server include disconnected players.')
    elif result.get('rating_mode')=='early_rejoin_stats_v1':
        description=('Win/loss and performance Elo awarded to all eight players. '
                     'Final stats were verified across early reconnects.')
    elif result.get('rating_mode')=='midround_rejoin_stats_v1':
        description=('Win/loss and performance Elo awarded to all eight players. '
                     'Final stats were verified across a mid-match reconnect.')
    elif result.get('rating_mode')=='match_rejoin_stats_v1':
        description=('Win/loss and performance Elo awarded to all eight players. '
                     'Final stats were verified across departures and reconnects.')
    elif result.get('rating_mode')=='match_result_only_rejoin':
        description=('Win/loss Elo awarded to all eight players. The match result was verified, '
                     'but incomplete or reset stats prevented performance adjustments.')
    if len(result['players'])>8:
        description=description.replace('all eight players', f"all {len(result['players'])} players")
    if 'series_score' in award:
        score=award['series_score']
        description=f"Series final: RNA {score[0]} – {score[1]} Lineage. Elo awarded once for the series."
        fields[0]={'name':'Maps played','value':'\n'.join(award['series_lines'])}
    if duo:description=description.replace('all eight players','all four players')
    return {'title':('2v2 Results for Match #' if duo else 'Results for Match #')+code,'description':description,'fields':fields,'buttons':[]}
