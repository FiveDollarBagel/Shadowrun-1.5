"""RCM1 durable administrator cancellation intent; no privileged operations."""
import hashlib,json,re
from pathlib import Path
from queue_core import require,canonical,snowflake

SCHEMA='shadowrun.rcm1.cancel.v1'

def schema(q):
    q.db.execute('CREATE TABLE IF NOT EXISTS rcm1_cancellations(match_id TEXT PRIMARY KEY, request TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL)')

def row(q,mid):
    schema(q)
    value=q.db.execute('SELECT * FROM rcm1_cancellations WHERE match_id=?',(mid,)).fetchone()
    return dict(value) if value else None

def checked(value):
    from live_bridge import checked_assignment
    require(isinstance(value,dict) and set(value)=={'schema','assignment','actor','interaction_id','reason'},'Invalid cancellation request')
    require(value['schema']==SCHEMA and snowflake(value['actor']) and snowflake(value['interaction_id']),'Invalid cancellation identity')
    require(isinstance(value['reason'],str) and 1<=len(value['reason'].strip())<=200 and not any(ord(c)<32 for c in value['reason']),'Enter a reason of 1–200 characters on one line.')
    checked_assignment(value['assignment'])
    return value

def find(q,number):
    require(type(number) is int and 1<=number<2**31,'Enter the match number shown by the bot.')
    record=q.db.execute('SELECT match_id FROM rq8_voice_matches WHERE code=?',(number,)).fetchone()
    require(record is not None,'That match number does not exist.')
    from series_queue import active_leg
    return active_leg(q,record[0])

def request(pilot,number,actor,interaction_id,reason):
    q=pilot.q;schema(q);mid=find(q,number)
    with q.transaction():
        return request_locked(pilot, mid, actor, interaction_id, reason)


def request_locked(pilot, mid, actor, interaction_id, reason, *, by_players=False):
    q = pilot.q
    require(q.db.in_transaction, 'Cancellation must be recorded in a queue transaction')
    require(snowflake(actor) and snowflake(interaction_id),'Invalid cancellation identity')
    require(isinstance(reason,str) and 1<=len(reason.strip())<=200 and not any(ord(c)<32 for c in reason),'Enter a reason of 1–200 characters on one line.')
    old=row(q,mid)
    if old:return mid,old['detail']
    m=q._match(mid);run=pilot.launch_record(mid)
    require(m['status'] in ('ready_check','start_pending','starting'),'This match is already closed; cancellation cannot reverse Elo.')
    require(not run or run['phase'] not in ('completed','closed_review'),'This match is already closed; cancellation cannot reverse Elo.')
    if m['status'] in ('ready_check','start_pending'):
        ids={r[0] for r in q.db.execute('SELECT discord_id FROM members WHERE match_id=?',(mid,))}
        if by_players:
            # Discard secondary format tickets so the group can add a player before rejoining.
            q.db.execute('DELETE FROM ranked_queue_choices WHERE discord_id IN (SELECT discord_id FROM entries WHERE match_id=?)',(mid,))
        q._cancel(mid,'player_cancelled_match' if by_players else 'administrator_cancelled_match',ids)
        if not by_players:
            q.db.execute("UPDATE meta SET value=0 WHERE key='pairing_paused'")
        detail='Cancelled before server launch. No Elo awarded. Players can queue again.'
        q.db.execute('INSERT INTO rcm1_cancellations VALUES(?,?,?,?)',(mid,canonical({'actor':actor,'interaction_id':interaction_id,'reason':reason}),'cancelled',detail))
        q._pump()
    else:
        value=checked(dict(schema=SCHEMA,assignment=pilot.assignment(mid),actor=actor,interaction_id=interaction_id,reason=reason))
        detail='Cancellation requested. Waiting for the worker to stop this match and verify cleanup; players remain reserved until confirmed.'
        q.db.execute('INSERT INTO rcm1_cancellations VALUES(?,?,?,?)',(mid,canonical(value),'pending',detail))
        q.db.execute("UPDATE live_runs SET phase='recovering',detail=?,updated=? WHERE match_id=? AND phase NOT IN ('completed','closed_review')",(detail,q.now(),mid))
    q.event('player_cancel_match' if by_players else 'administrator_cancel_match',mid,{'actor':actor,'interaction_id':interaction_id,'reason':reason})
    return mid,detail

def pending(q,mid):
    r=row(q,mid)
    return r is not None and r['state']=='pending'

def handoff_blocked(q,mid):
    r=row(q,mid)
    return r is not None and r['state'] in ('pending','cancelled')

def finish(pilot,mid,result):
    q=pilot.q;r=row(q,mid);require(r is not None,'Missing cancellation intent')
    value=checked(json.loads(r['request']))
    require(result.get('schema')=='shadowrun.rcm1.result.v1' and result.get('request_sha256')==hashlib.sha256(canonical(value).encode()).hexdigest() and result.get('run_id')==mid,'Cancellation response mismatch')
    require(result.get('state') in ('cancelled','refused'),'Cancellation is not complete yet')
    with q.transaction():
        if row(q,mid)['state']!='pending':return
        detail=result['detail']
        if result['state']=='cancelled':
            require(result.get('cleanup_verified') is True and result.get('rank_updates') is False,'Cleanup is not confirmed')
            require(q._match(mid)['status']=='starting','Match changed during cancellation')
            voted = q.db.execute("SELECT 1 FROM events WHERE match_id=? AND kind='player_cancel_match' LIMIT 1",(mid,)).fetchone()
            reason = 'player_cancelled_match' if voted else 'administrator_cancelled_match'
            q.db.execute("UPDATE matches SET status='cancelled',reason=? WHERE id=?",(reason,mid))
            q.db.execute("UPDATE launches SET state='cancelled' WHERE match_id=?",(mid,))
            q.db.execute("UPDATE live_runs SET phase='closed_review',detail=?,updated=? WHERE match_id=?",(detail,q.now(),mid))
            if result.get('native_started') is True:
                import series_queue
                series_queue.remember(q,mid)
            if voted:
                q.db.execute('DELETE FROM entries WHERE match_id=?',(mid,))
            else:
                from ranked_queues import release
                for entry in q.db.execute('SELECT discord_id FROM entries WHERE match_id=?',(mid,)).fetchall():
                    release(q,mid,entry[0],drop_format=True)
            if not voted:
                q.db.execute("UPDATE meta SET value=0 WHERE key='pairing_paused'")
            q._pump()
        else:
            q.db.execute("UPDATE live_runs SET phase='recovering',detail=?,updated=? WHERE match_id=? AND phase NOT IN ('completed','closed_review')",(detail,q.now(),mid))
        q.db.execute('UPDATE rcm1_cancellations SET state=?,detail=? WHERE match_id=?',(result['state'],detail,mid))
        q.event('cancel_match_'+result['state'],mid,{'detail':detail})

async def cycle(bot):
    import asyncio
    schema(bot.q)
    from local_transport import publish
    from account_links import read_json
    for r in list(bot.q.db.execute("SELECT * FROM rcm1_cancellations WHERE state='pending'")):
        mid=r['match_id'];value=checked(json.loads(r['request']))
        tasks=[t for t in bot.launch_tasks if t.get_name()=='rcm1-handoff-'+mid]
        for task in tasks:task.cancel()
        if tasks:await asyncio.gather(*tasks,return_exceptions=True)
        publish(bot.transport.bus/'requests'/(mid+'.cancel'),value)
        path=bot.transport.bus/'responses'/(mid+'.cancel-result.json')
        if path.exists():
            result=read_json(path,owner=0,limit=8192)
            if result.get('state') in ('cancelled','refused'):finish(bot.pilot,mid,result)

def model(pilot,mid):
    r=row(pilot.q,mid)
    if not r or r['state']=='refused':return None
    import discord
    from rq8_voice import code_for
    value=json.loads(r['request'])
    reason=discord.utils.escape_mentions(discord.utils.escape_markdown(value['reason']))
    title='Cancelled' if r['state']=='cancelled' else 'Cancelling'
    if title == 'Cancelled' and pilot.q._match(mid)['reason'] == 'player_cancelled_match':
        return {'title':'Match #'+code_for(pilot.q,mid)+' — Cancelled by players',
                'description':'Two players from each team voted to cancel. No Elo awarded. Players can queue again.',
                'buttons':[]}
    return {'title':'Match #'+code_for(pilot.q,mid)+' — '+title,'description':r['detail']+'\n\nReason: '+reason,'buttons':[]}
