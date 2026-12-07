"""RQ4 unprivileged VPS bot, using a local request/result mailbox."""
import starter_elo
import asyncio
import os
from pathlib import Path
import sys
import tarfile

import ranked_queues
import player_cancel
from ranked_board import RankedBoardMixin, board_model
from discord_bot import InstanceLock
from live_bot import LiveBot
from ranked_admin import AdminCommandsMixin
from queue_timeout_discord import QueueTimeoutMixin
from rq8_voice import VoiceMixin, code_for, display_match
from live_bridge import INSPECTION_REASONS, LivePilot, inspection_reason
from pilot import read_config
from queue_core import require
from local_transport import LocalTransport
from account_links import lookup, snapshot_links

STATE=Path('/var/lib/shadowrun-queue-live')


class HostedPilot(LivePilot):
    shared_resources_required=True
    repeat_matches=True
    state_mode="rl1-ranked-live-v1"
    connected_message='Ranked connected. 2v2, 4v4 Best of 1 and Best of 3 queues ready.'
    def __init__(self,*args,map_seed=None,**kwargs):
        super().__init__(*args,**kwargs)
        import queue_maps
        try:
            queue_maps.initialize(self.q,map_seed)
            player_cancel.initialize(self.q)
        except BaseException:self.q.close();raise
    def claim(self,mid):
        import queue_maps
        queue_maps.frozen(self.q,mid,code_for(self.q,mid))
        return super().claim(mid)
    def command(self,custom_id,actor,origin,**kwargs):
        require(custom_id not in ('rq2:resume','rq2:reset'),
                'Use the administrator slash commands instead of the old buttons')
        if custom_id in ('rq2:join','rq2:join2v2','rq2:join3'):
            require(not ranked_queues.maintenance_paused(self.q),ranked_queues.PAUSE_MESSAGE)
        return super().command(custom_id,actor,origin,**kwargs)
    def rating_for(self,actor,player_id):
        old=self.q.db.execute('SELECT a.rating FROM entries e JOIN accounts a USING(discord_id) WHERE discord_id=?',(actor,)).fetchone()
        if old:return old[0]
        from live_awards import read_ratings
        return read_ratings(Path('/var/lib/shadowrun-ranked-live')).get(player_id,starter_elo.START)
    def board(self):
        model=board_model(self.q)
        if ranked_queues.maintenance_paused(self.q):
            model['title']='Shadowrun Ranked Queue · Paused'
            model['description']='**Paused for maintenance.** You can still leave a queue.\n\n'+model['description']
        return model
    def match_model(self,mid):
        return player_cancel.decorate(self, mid, self._match_card(mid))

    def _match_card(self,mid):
        import cancel_match
        cancelled=cancel_match.model(self,mid)
        if cancelled is not None:return cancelled
        run=self.launch_record(mid)
        if run and run['phase']=='completed':
            award=__import__('json').loads(run['outcome'])['award']
            if award.get('schema')=='shadowrun.ranked.series-map.v1':
                import map_catalog
                next_mid=map_catalog.leg_id(award['series']['root'],award['series']['leg']+1)
                score=award['series_score']
                return {'title':'Best of 3 · Map '+str(award['series']['leg'])+' complete',
                        'description':award['series_lines'][-1]+f"\nSeries: {score[0]}–{score[1]}. Join Ranked Match #"+code_for(self.q,next_mid)+" for the next map.",
                        'buttons':[]}
            from results_post import result_model
            return result_model(code_for(self.q,mid),__import__('json').loads(run['outcome'])['award'])
        m=super().match_model(mid)
        for old,new in [('Ready BOTH manually in game.','All assigned players must ready up manually in game.'),
                        ('Both accepting and joining voice starts one private server. No Elo changes.','The server is prepared once everyone accepts.'),
                        ('Private pilot only. No game server or Elo changes.','Click Accept before the deadline.'),
                        ('Single full match. No Elo updates. Keep the bot window open.','One full match. Elo is awarded after the final result is validated.')]:
            m['description']=m['description'].replace(old,new)
        if run and run['phase']=='preparing':
            # One user-visible preparation message, regardless of internal progress.
            m['description']='Teams assigned. Preparing the private game server.\n'+m['description'].split('\n',1)[1]
        if run and run['phase']=='ready':
            m['description']='Join Ranked Match #'+code_for(self.q,mid)+' in the game server browser. Play one COMPLETE match.\n'+m['description'].split('\n',1)[1]
        leg=self.q.db.execute('SELECT root,leg FROM ranked_series_legs WHERE match_id=?',(mid,)).fetchone()
        if leg and run and leg[0]==mid and run['phase'] in ('ready','in_progress','match_complete'):
            detail=run['detail']
            if detail.startswith('Best of 3 · '):
                teams=m['description'].split('\n',1)[1]
                teams=teams.replace('One full match. Elo is awarded after the final result is validated.','Elo is awarded once for the series.')
                m['description']=detail+'\n'+teams
                return display_match(self,mid,m)
        if leg:m['description']='Best of 3 · Series #'+code_for(self.q,leg[0])+' · Map '+str(leg[1])+'\n'+m['description']
        return display_match(self,mid,m)


class HostedBot(player_cancel.VoteInteractionMixin,RankedBoardMixin,QueueTimeoutMixin,AdminCommandsMixin,VoiceMixin,LiveBot):
    async def ready_handoff(self,mid):
        if player_cancel.settle_before_launch(self.pilot, mid):
            self.wake.set()
            return
        await super().ready_handoff(mid)
        self.launch_task.set_name('rcm1-handoff-'+mid)

    async def cycle(self):
        await __import__('cancel_match').cycle(self)
        await super().cycle()

    async def launch_once(self,mid,assignment):
        try:
            if __import__('cancel_match').handoff_blocked(self.q,mid):return
            if self.pilot.automatic_accounts:
                rows=self.pilot.q.db.execute('SELECT discord_id FROM members WHERE match_id=?',(mid,)).fetchall()
                links={r[0]:self.pilot.resolve_account(r[0]) for r in rows}
                import queue_maps
                await self.transport.launch(assignment,account_links=links,match_settings=queue_maps.get(self.q,mid))
            else:await self.transport.launch(assignment)
            self.q.db.execute('UPDATE rq8_voice_matches SET submitted=1,issue=NULL WHERE match_id=?',(mid,))
            self.pilot.progress(mid,'preparing','Teams assigned. Preparing the private game server.')
        except asyncio.CancelledError:raise
        except Exception as exc:
            self.pilot.progress(mid,'recovering','Local handoff needs inspection. No duplicate request will be sent.')
            self.voice_issue(mid,exc)
    async def poll_run(self,mid):
        if __import__('cancel_match').pending(self.q,mid):return
        try:
            row=self.q.db.execute('SELECT submitted FROM rq8_voice_matches WHERE match_id=?',(mid,)).fetchone()
            if row is not None and not row[0]:
                await self.launch_once(mid,self.pilot.assignment(mid))
                return
            status=await self.transport.status(self.pilot.assignment(mid))
            phase=status['phase']
            if phase in ('in_progress','match_complete','closing','finished') or (self.transport.bus/'responses'/(mid+'.started.json')).is_file():
                import series_queue
                with self.q.transaction():series_queue.remember(self.q,mid)
            progress=status.get('series_progress')
            if progress and phase in ('ready','in_progress','match_complete'):
                import map_catalog,queue_maps,series_queue
                plan=queue_maps.get(self.q,mid)['series']
                leg=progress['leg'];score=progress['score'];stage=progress['stage']
                with self.q.transaction():series_queue.remember_series_maps(self.q,mid,progress['started'])
                current=map_catalog.item(plan['maps'][leg-1])['map']
                tip={'ready':('Join Ranked Match #'+code_for(self.q,mid)+' and ready up.' if leg==1 else 'Stay in this server and ready up for the next map.'),
                     'playing':'Match in progress. Stay in this server between maps.',
                     'review':'Map result needs inspection. Lobby held open for an administrator.',
                     'rotating':'Map complete. Stay in the lobby for the next map.',
                     'finished':'Series complete. Saving results and closing the server.'}[stage]
                detail=f'Best of 3 · Map {leg} · {current} · RNA {score[0]}–{score[1]} Lineage. '+tip
                self.pilot.progress(mid,'in_progress' if progress['started'] else 'ready',detail)
                return
            if phase=='launch_denied':
                with self.q.transaction():
                    q=self.q
                    if q._match(mid)['status']=='starting':
                        dids={row[0] for row in q.db.execute('SELECT discord_id FROM members WHERE match_id=?',(mid,))}
                        q._cancel(mid,'launch_denied',remove=dids,allow_claimed=True)
                        q.db.execute("UPDATE live_runs SET phase='closed_review',detail=?,updated=? WHERE match_id=?",
                                     ('Server launch declined. Other queue tickets restored.',q.now(),mid))
                        q._pump()
            elif phase=='finished':
                path=await self.transport.download(mid)
                try:self.pilot.finish(mid,path)
                except (ValueError, OSError, EOFError, KeyError, TypeError, AttributeError, tarfile.TarError) as exc:
                    reason = inspection_reason(exc, 'Queue completion needs inspection')
                    self.pilot.progress(mid, 'review', 'Server report saved. ' + reason + '.', completion_review=reason)
                else:print('Ranked map result confirmed and server closed.',flush=True)
            elif phase=='in_progress':
                self.pilot.progress(mid,'in_progress','The game has started.')
            elif phase=='match_complete':
                self.pilot.progress(mid,'match_complete','Final results reached. Saving results and closing the server.')
            elif phase=='closing':
                self.pilot.progress(mid,'match_complete','Result saved; waiting for the server to finish closing.')
            elif phase=='ready':
                self.pilot.progress(mid,'ready','Join Ranked '+mid[:8]+' in the game server browser. Play one COMPLETE match.')
            elif phase=='preparing':
                self.pilot.progress(mid,'preparing','Preparing private configuration and Wine profile. Resources are shared read-only.')
            elif phase == 'review' and status.get('inspection_reason') in INSPECTION_REASONS:
                self.pilot.progress(mid, 'review', status['inspection_reason'] + '. Collect the ranked report.')
            else:self.pilot.progress(mid,'review','Local controller needs inspection. Collect the ranked report.')
        except asyncio.CancelledError:raise
        except Exception:
            self.pilot.progress(mid,'recovering','Waiting for the local worker status. No second server will be launched.')


def main():
    require(os.geteuid()!=0,'The Discord bot must not run as root')
    lock=InstanceLock(STATE/'bot.lock');pilot=None
    try:
        c=read_config('/etc/shadowrun-ranked-live/config.json')
        require(c.get('account_source')=='launcher_auth','RQ7 requires migrated queue settings')
        snapshot_links(None)
        from live_awards import read_ratings
        read_ratings(Path('/var/lib/shadowrun-ranked-live'))
        pilot=HostedPilot(STATE/'queue.sqlite3',c,
                          account_lookup=lambda actor: lookup(None,actor))
        transport=LocalTransport(STATE)
        asyncio.run(transport.preflight())
        credential=Path(os.environ['CREDENTIALS_DIRECTORY'])/'bot.token'
        token=credential.read_text().strip();require(bool(token),'Missing Discord bot credential')
        HostedBot(pilot,transport).run(token,log_handler=None)
    finally:
        if pilot:pilot.q.close()
        lock.close()


if __name__=='__main__':main()
