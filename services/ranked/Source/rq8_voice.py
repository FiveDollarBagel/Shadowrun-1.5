"""RQ8 Discord presentation/voice lifecycle. Never chooses game teams or grants access."""
import asyncio
import hashlib
import time
import discord
from queue_core import canonical, require


def schema(q):
    q.db.execute('''CREATE TABLE IF NOT EXISTS rq8_voice_matches(
      code INTEGER PRIMARY KEY AUTOINCREMENT, match_id TEXT NOT NULL UNIQUE,
      submitted INTEGER NOT NULL DEFAULT 0, split_done INTEGER NOT NULL DEFAULT 0,
      cleanup_done INTEGER NOT NULL DEFAULT 0, issue TEXT)''')


def code_for(q,mid):
    schema(q)
    require(q.db.execute('SELECT 1 FROM matches WHERE id=?',(mid,)).fetchone(),'Unknown match')
    if q.db.execute('SELECT code FROM rq8_voice_matches WHERE match_id=?',(mid,)).fetchone() is None:
        q.db.execute('INSERT INTO rq8_voice_matches(match_id) VALUES(?)',(mid,))
    return f"{q.db.execute('SELECT code FROM rq8_voice_matches WHERE match_id=?',(mid,)).fetchone()[0]:04d}"


def display_match(pilot,mid,model):
    code=code_for(pilot.q,mid)
    run=pilot.launch_record(mid)
    names={'preparing':'Server Being Prepared','ready':'Server Ready','in_progress':'Match in Progress',
           'match_complete':'Match Complete','completed':'Match Complete',
           'review':'Needs Inspection','closed_review':'Closed — Result Held for Inspection','recovering':'Checking Server Status'}
    phase=names.get(run['phase'],'Ready Check') if run else ('Ready Check' if pilot.q._match(mid)['status'] in ('ready_check','start_pending') else 'Ready Check Ended')
    from ranked_queues import mode_of
    model['title']=mode_of(pilot.q,mid)+' Match #'+code+' — '+phase
    row=pilot.q.db.execute('SELECT issue FROM rq8_voice_matches WHERE match_id=?',(mid,)).fetchone()
    if row and row[0]:model['description']+='\n\nOptional team voice is unavailable.'
    model['description']+='\n\nReference: Match #'+code
    return model


def voice_state(guild,did):
    # Public channel caches work without the privileged Members intent.
    for channel in guild.voice_channels:
        state=channel.voice_states.get(did)
        if state is not None:return state
    return None


class VoiceMixin:
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        schema(self.q)
        self.member_checks={}
        self.voice_locks={}
        self.live_next_poll=0
        self.match_errors={}
        self.voice_retry_after={}
        self.optional_tasks={}
        self.optional_retry={}

    def channels(self):
        guild=self.get_guild(int(self.c['guild_id']))
        require(guild and not guild.unavailable and guild.me, 'Ranked Discord server unavailable')
        text=guild.get_channel(int(self.c['queue_channel_id']))
        require(isinstance(text,discord.TextChannel), 'Ranked queue text channel unavailable')
        perms=text.permissions_for(guild.me)
        require(perms.view_channel and perms.send_messages and perms.embed_links and perms.read_message_history,
                'Ranked queue text permissions missing')
        category=guild.get_channel(int(self.c['voice_category_id']))
        return guild,text,category if isinstance(category,discord.CategoryChannel) else None

    def schedule_voice(self,mid):
        if mid in self.optional_tasks or time.monotonic()<self.optional_retry.get(mid,0):return
        self.optional_tasks[mid]=asyncio.create_task(self.optional_voice(mid))

    async def optional_voice(self,mid):
        try:
            guild,_,category=self.channels()
            if category is None:return
            async with self.voice_locks.setdefault(mid,asyncio.Lock()):
                if self.q._match(mid)['status']=='ready_check':
                    chan=await self.ensure_voice(mid,guild,category)
                    if chan and self.q._match(mid)['status']=='ready_check':
                        self.q.bind_staging(mid,str(chan.id))
                    return
            if self.q._match(mid)['status']=='starting':
                await self.split_teams(mid)
        except (discord.HTTPException,ValueError,OSError) as exc:
            self.voice_issue(mid,exc)
        finally:
            self.optional_tasks.pop(mid,None)
            self.optional_retry[mid]=time.monotonic()+10

    async def close(self):
        jobs=list(self.optional_tasks.values())
        for job in jobs:job.cancel()
        if jobs:await asyncio.gather(*jobs,return_exceptions=True)
        await super().close()

    def voice_name(self,mid,kind):
        return {'lobby':'Match','0':'RNA','1':'Lineage'}[kind]+' #'+code_for(self.q,mid)

    def voice_key(self,mid,kind):return 'rq8voice:'+mid+':'+kind

    def roster(self,mid):
        return [dict(r) for r in self.q.db.execute('SELECT discord_id,team FROM members WHERE match_id=? ORDER BY discord_id',(mid,))]

    async def owned_voice(self,mid,kind,guild,category,create=True):
        key=self.voice_key(mid,kind);obj=self.j.get(key)
        if obj and obj['state']=='rejected':
            # A confirmed 403 did not create a channel; it is safe to retry.
            if not create:return None
            require(time.monotonic()>=self.voice_retry_after.get(key,0),
                    'Discord denied voice creation; check bot permissions (retry within 30 seconds)')
            require(not obj['object_id'] and not obj['channel_id'],'Rejected creation has an unexpected channel ID')
            obj=None
        if obj:
            if obj['state']=='deleted':return None
            require(obj['state']=='ready','Uncertain Discord voice creation; inspect RQ8 journal before retrying')
            channel=guild.get_channel(int(obj['object_id']))
            if channel is None:
                try: channel=await guild.fetch_channel(int(obj['object_id']))
                except discord.NotFound:
                    self.j.record(key,'deleted');return None
            require(isinstance(channel,discord.VoiceChannel) and channel.category_id==category.id
                    and channel.name in (self.voice_name(mid,kind),self.voice_name(mid,kind).replace(' #','')),'Owned match channel moved/renamed; inspect before cleanup')
            return channel
        if not create:return None
        # Explicit public overwrites: no inherited category role denies or roster locks.
        overwrites={guild.default_role:discord.PermissionOverwrite(view_channel=True,connect=True,speak=True),
            guild.me:discord.PermissionOverwrite(view_channel=True,connect=True,manage_channels=True,move_members=True)}
        require(self.healthy(),'Discord disconnected during voice creation')
        if self.j.get(key) is None:self.j.begin_create(key,'voice')
        else:self.j.record(key,'creating')
        try:
            channel=await guild.create_voice_channel(self.voice_name(mid,kind),category=category,overwrites=overwrites,user_limit=0,
                reason='Shadowrun Match'+code_for(self.q,mid)+' '+kind)
        except discord.Forbidden:
            self.j.record(key,'rejected',error='permission_denied')
            self.voice_retry_after[key]=time.monotonic()+30
            raise
        except BaseException:
            self.j.record(key,'uncertain',error='creation_outcome_unknown');raise
        self.j.record(key,'ready',object_id=str(channel.id),channel_id=str(channel.id))
        return channel

    async def ensure_voice(self,mid,guild,category):
        return await self.owned_voice(mid,'lobby',guild,category)

    async def remove_empty(self,mid,kind,guild,category):
        channel=await self.owned_voice(mid,kind,guild,category,create=False)
        if channel is None:return True
        require(self.healthy(),'Discord disconnected; channel cleanup postponed')
        if channel.voice_states:return False
        try:await channel.delete(reason='Shadowrun Match'+code_for(self.q,mid)+' channel finished')
        except discord.NotFound:pass
        self.j.record(self.voice_key(mid,kind),'deleted')
        return True

    async def split_teams(self,mid):
        async with self.voice_locks.setdefault(mid,asyncio.Lock()):
            row=self.q.db.execute('SELECT split_done FROM rq8_voice_matches WHERE match_id=?',(mid,)).fetchone()
            require(row is not None,'Missing match voice record')
            if row[0]:return
            guild,_,category=self.channels();generation=self.generation
            # Team IDs come from the already claimed game assignment in SQLite.
            self.pilot.assignment(mid)
            lobby=await self.owned_voice(mid,'lobby',guild,category,create=False)
            teams={str(t):await self.owned_voice(mid,str(t),guild,category) for t in (0,1)}
            require(all(teams.values()),'Team voice channel deleted before launch')
            for player in self.roster(mid):
                require(self.healthy() and generation==self.generation,'Discord reconnected during team split')
                target=teams[str(player['team'])];did=int(player['discord_id'])
                state=voice_state(guild,did)
                if state is None or lobby is None or state.channel.id!=lobby.id:continue
                member=guild.get_member(did) or await guild.fetch_member(did)
                state=voice_state(guild,did)
                if state is None or state.channel.id!=lobby.id:continue
                await member.move_to(target,reason='Shadowrun Match'+code_for(self.q,mid)+' assigned team')
            require(self.healthy() and generation==self.generation,'Discord changed during optional voice moves')
            # Allow Discord to confirm moves without routing an assigned player as a spectator.
            assigned={int(p['discord_id']) for p in self.roster(mid)}
            if lobby is not None and assigned.intersection(lobby.voice_states):return
            # Spectators may join staging too. They are not assigned to a team;
            # return them to the permanent lobby so they cannot stall launch.
            if lobby is not None:
                target=guild.get_channel(int(self.c['return_voice_channel_id']))
                require(isinstance(target,discord.VoiceChannel) and target.category_id==category.id,'Return lobby unavailable')
                for did in list(lobby.voice_states):
                    require(self.healthy() and generation==self.generation,'Voice changed during spectator move')
                    member=guild.get_member(did) or await guild.fetch_member(did)
                    state=voice_state(guild,did)
                    if state and state.channel.id==lobby.id:
                        await member.move_to(target,reason='Shadowrun staging lobby closed')
            if not await self.remove_empty(mid,'lobby',guild,category):
                raise ValueError('Match lobby still occupied; do not delete occupied channels')
            self.q.db.execute('UPDATE rq8_voice_matches SET split_done=1,issue=NULL WHERE match_id=?',(mid,))
            print('RQ8 teams split for Match'+code_for(self.q,mid),flush=True)

    async def cleanup_match(self,mid,guild,category):
        async with self.voice_locks.setdefault(mid,asyncio.Lock()):
            row=self.q.db.execute('SELECT cleanup_done FROM rq8_voice_matches WHERE match_id=?',(mid,)).fetchone()
            if not row or row[0]:return
            target=guild.get_channel(int(self.c['return_voice_channel_id']))
            require(isinstance(target,discord.VoiceChannel) and target.category_id==category.id,'Return lobby unavailable; retaining team channels')
            generation=self.generation
            # Only users still in THIS match's owned channels get moved. Never
            # reconnect a disconnected user or move someone out of another chat.
            for kind in ('lobby','0','1'):
                channel=await self.owned_voice(mid,kind,guild,category,create=False)
                if channel is None:continue
                for did in list(channel.voice_states):
                    require(self.healthy() and generation==self.generation,'Voice synchronization changed; cleanup postponed')
                    member=guild.get_member(did) or await guild.fetch_member(did)
                    state=voice_state(guild,did)
                    if state and state.channel.id==channel.id:
                        await member.move_to(target,reason='Shadowrun Match'+code_for(self.q,mid)+' ended')
                if not await self.remove_empty(mid,kind,guild,category):return
            self.q.db.execute('UPDATE rq8_voice_matches SET cleanup_done=1,issue=NULL WHERE match_id=?',(mid,))
            print('RQ8 voice cleanup complete for Match'+code_for(self.q,mid),flush=True)

    def voice_issue(self,mid,exc):
        # Sanitized fixed exception type; no HTTP payloads/tokens or config dumps.
        detail=type(exc).__name__+(': '+str(exc)[:160] if isinstance(exc,ValueError) else '')
        self.q.db.execute('UPDATE rq8_voice_matches SET issue=? WHERE match_id=?',(detail,mid))
        if self.match_errors.get(mid)!=detail:
            print('RQ8 voice recovery pending for Match'+code_for(self.q,mid)+': '+detail,flush=True)
            self.match_errors[mid]=detail

    async def cycle(self):
        self.q.gateway_available=self.healthy()
        if not self.q.gateway_available:self.q.tick();return
        generation=self.generation;guild,text,category=self.channels();match_text=self.match_channel(guild,text)
        self.q.tick()
        await self.ensure_message('board',text,self.pilot.board())
        if time.monotonic()>=self.live_next_poll and not self.launch_tasks:
            for row in list(self.q.db.execute("SELECT match_id FROM live_runs WHERE phase NOT IN ('completed','review','closed_review')")):
                await self.poll_run(row[0])
            self.live_next_poll=time.monotonic()+2
        for match in self.q.state()['matches']:
            mid=match['id']
            if match['status']=='starting':
                voice=self.q.db.execute('SELECT split_done FROM rq8_voice_matches WHERE match_id=?',(mid,)).fetchone()
                if voice is not None and not voice[0]:self.schedule_voice(mid)
            if match['status'] not in ('ready_check','start_pending'):continue
            try:
                if time.monotonic()>=self.member_checks.get(mid,0):
                    if not await self.check_members(mid,guild):continue
                    self.member_checks[mid]=time.monotonic()+15
                require(self.healthy() and generation==self.generation,'Gateway changed during ready check')
                if self.q._match(mid)['status'] not in ('ready_check','start_pending'):continue
                model=self.pilot.match_model(mid);ids=[p['discord_id'] for p in match['members']]
                await self.ensure_message('match:'+mid,match_text,model,ping_ids=ids)
                for did in ids:
                    if self.j.get('dm:'+mid+':'+did) is None:
                        try:await self.dm(mid,did,guild,model)
                        except (discord.HTTPException,ValueError,OSError):pass
                require(self.healthy() and generation==self.generation,'Gateway changed during ready notification')
                if self.q._match(mid)['status'] not in ('ready_check','start_pending'):continue
                if self.q._match(mid)['status']=='start_pending':await self.ready_handoff(mid)
                else:self.schedule_voice(mid)
            except (discord.HTTPException,ValueError,OSError) as exc:self.voice_issue(mid,exc)
        # No old RQ2 channel is adopted: RQ8 cleans only its journaled IDs.
        for row in list(self.q.db.execute('SELECT match_id FROM rq8_voice_matches WHERE cleanup_done=0')):
            mid=row[0];state=self.q._match(mid)['status']
            if state in ('cancelled','diagnostic_complete') and category is not None:
                try:await self.cleanup_match(mid,guild,category)
                except (discord.HTTPException,ValueError,OSError) as exc:self.voice_issue(mid,exc)
        for obj in self.j.rows('match:'):
            mid=obj['key'].split(':')[1]
            await self.ensure_message(obj['key'],match_text,self.pilot.match_model(mid))
            # Update only the already-created DM, never send repeat match DMs.
            for dm in self.j.rows('dm:'+mid+':'):
                if dm['state']!='ready':continue
                model=self.pilot.match_model(mid)
                if dm['content_hash']==hashlib.sha256(canonical(model).encode()).hexdigest():continue
                try:
                    channel=self.get_channel(int(dm['channel_id'])) or await self.fetch_channel(int(dm['channel_id']))
                    await self.ensure_message(dm['key'],channel,model)
                except discord.HTTPException:pass
        await self.ensure_message('board',text,self.pilot.board())
