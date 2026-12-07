"""RQ2 runnable private Discord pilot. No game worker, auth writes or ratings.

Run with --config <file> --state <new-directory>. Token is prompted without echo
or read from SHADOWRUN_QUEUE_BOT_TOKEN. Never put credentials in configuration.
"""
import argparse
import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
import sys
import time
from getpass import getpass

import discord
from pilot import Pilot, read_config
from queue_core import canonical, require


class InstanceLock:
    """OS releases the lock on process exit; no stale PID deletion needed."""
    def __init__(self, path):
        self.file = open(path, 'a+b')
        self.file.seek(0)
        self.file.write(b'0')
        self.file.flush()
        self.file.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file.close()
            raise RuntimeError('Another RQ2 bot is using this state folder') from None

    def close(self):
        self.file.close()


def view(model):
    result = discord.ui.View(timeout=None)
    for label, custom, style in model['buttons']:
        result.add_item(discord.ui.Button(label=label, custom_id=custom, style=getattr(discord.ButtonStyle,style)))
    return result


def embeds(model,key):
    return ([embed(model['map_list'],'map_list')] if key=='board' and 'map_list' in model else [])+[embed(model,key)]


def embed(model, key):
    result = discord.Embed(title=model['title'], description=model['description'], color=0xe69a27)
    if key!='map_list':result.set_footer(text='Shadowrun • Ranked')
    for field in model.get('fields',[]):result.add_field(name=field['name'],value=field['value'],inline=False)
    return result


class QueueBot(discord.Client):
    def __init__(self, pilot):
        intents = discord.Intents.none()
        intents.guilds = True
        intents.voice_states = True
        # No Message Content, Presence or Members privileged intent is needed.
        super().__init__(intents=intents, allowed_mentions=discord.AllowedMentions.none())
        self.pilot, self.q, self.j = pilot, pilot.q, pilot.journal
        self.c = pilot.config
        self.connected = False
        self.generation = 0
        self.loop_task = None
        self.wake = asyncio.Event()
        self.message_locks = {}
        self.message_cache = {}
        self.q.db.executescript('''
          CREATE TABLE IF NOT EXISTS interaction_receipts(id TEXT PRIMARY KEY, reply TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS pilot_closures(match_id TEXT PRIMARY KEY, ended REAL NOT NULL);
        ''')

    async def setup_hook(self):
        # Components dispatch through on_interaction, including after restart;
        # no in-memory callback/view registration is needed to recognize IDs.
        self.loop_task = asyncio.create_task(self.coordinator())

    def channels(self):
        guild = self.get_guild(int(self.c['guild_id']))
        require(guild is not None and not guild.unavailable, 'Configured Discord server is unavailable')
        text = guild.get_channel(int(self.c['queue_channel_id']))
        category = guild.get_channel(int(self.c['voice_category_id']))
        require(isinstance(text,discord.TextChannel) and isinstance(category,discord.CategoryChannel),
                'Configure a text channel and a voice category in the same server')
        require(guild.me is not None, 'Bot member state is unavailable')
        perms = text.permissions_for(guild.me)
        require(perms.view_channel and perms.send_messages and perms.embed_links and perms.read_message_history,
                'Bot needs View Channel, Send Messages, Embed Links and Read Message History in the test channel')
        perms = category.permissions_for(guild.me)
        require(perms.view_channel and perms.manage_channels and perms.manage_roles and perms.connect,
                'Bot needs View Channel, Manage Channels, Manage Permissions and Connect in the test category')
        return guild,text,category

    def match_channel(self,guild,queue_channel):
        text=guild.get_channel(int(self.c.get('match_channel_id',self.c['queue_channel_id']))) if self.c.get('match_channel_id') else queue_channel
        require(isinstance(text,discord.TextChannel),'Configure a match text channel in the same server')
        perms=text.permissions_for(guild.me)
        require(perms.view_channel and perms.send_messages and perms.embed_links and perms.read_message_history,
                'Bot needs View, Send, Embed Links and Read History in the match channel')
        return text

    async def on_ready(self):
        try:
            guild,text,category=self.channels()
            self.match_channel(guild,text)
            with self.q.transaction():
                old = self.q.db.execute('SELECT digest FROM pilot_config WHERE id=2').fetchone()
                require(old is None or old[0] == str(self.user.id), 'State belongs to a different Discord bot')
                self.q.db.execute('INSERT OR IGNORE INTO pilot_config VALUES(2,?)',(str(self.user.id),))
            self.connected = True
            print(getattr(self.pilot, 'connected_message', 'RQ2 connected. Private pilot only; no game server or rating updates.'), flush=True)
        except ValueError as e:
            print('RQ2 setup stopped: '+str(e), flush=True)
            await self.close()

    async def on_disconnect(self):
        self.connected = False
        self.generation += 1
        self.q.voice_sync_lost()

    async def on_resumed(self):
        # discord.py dispatches RESUMED after replaying missed Gateway events.
        try:
            self.channels()
            self.connected = True
        except ValueError:
            self.connected = False

    async def on_guild_unavailable(self, guild):
        if str(guild.id) == self.c['guild_id']:
            await self.on_disconnect()

    async def on_guild_available(self, guild):
        if self.is_ready() and str(guild.id) == self.c['guild_id']:
            await self.on_resumed()

    def healthy(self):
        return self.connected and self.is_ready()

    async def on_interaction(self, interaction):
        if interaction.type != discord.InteractionType.component:
            return
        custom = (interaction.data or {}).get('custom_id','')
        if not isinstance(custom,str) or not custom.startswith('rq2:'):
            return
        # Acknowledge before REST membership checks, never depend on a 3s request.
        await interaction.response.defer(thinking=False)
        message = interaction.message
        if not message or not self.user or message.author.id != self.user.id:
            print('RQ8 ignored unrecognized queue message.',flush=True)
            return
        actor = str(interaction.user.id)
        if not self.pilot.automatic_accounts and actor not in self.c['test_accounts'] and actor not in self.c['operator_ids']:
            print('RQ8 ignored account outside pilot.',flush=True)
            return
        receipt = self.q.db.execute('SELECT reply FROM interaction_receipts WHERE id=?',(str(interaction.id),)).fetchone()
        if receipt:
            self.wake.set()
            return
        generation = self.generation
        try:
            require(self.healthy(), 'Discord is reconnecting. Please try again shortly.')
            guild,_,_ = self.channels()
            member = interaction.user if (isinstance(interaction.user,discord.Member) and interaction.guild_id == guild.id) else await guild.fetch_member(interaction.user.id)
            require(not member.bot, 'Bot accounts cannot join the queue')
            require(self.healthy() and generation == self.generation, 'Discord reconnected during this request; please retry')
            origin = {'guild_id':str(interaction.guild_id) if interaction.guild_id else None,
                      'channel_id':str(interaction.channel_id),'message_id':str(message.id)}
            # Durable pre-action receipt avoids replaying a reset/decline across
            # a process crash. A crash here asks the user for a new click, not a
            # blind replay that could affect a later match.
            with self.q.transaction():
                inserted = self.q.db.execute('INSERT OR IGNORE INTO interaction_receipts VALUES(?,?)',
                    (str(interaction.id),'This click was already received. Check the queue; if needed, click again.')).rowcount
            if not inserted:
                reply = 'This click was already received. Check the queue message.'
            else:
                try:
                    reply = self.pilot.command(custom,actor,origin,member_name=member.display_name)
                except ValueError as e:
                    reply = str(e)
                self.q.db.execute('UPDATE interaction_receipts SET reply=? WHERE id=?',(reply,str(interaction.id)))
        except discord.NotFound:
            reply = 'Join the configured Shadowrun Discord server before using this queue.'
        except discord.HTTPException:
            reply = 'Could not verify Discord membership. Please try again shortly.'
        except ValueError as e:
            reply = str(e)
        # Silent component acknowledgement; shared posts are the source of truth.
        self.wake.set()
        try:
            _,text,_ = self.channels()
            await self.ensure_message('board',text,self.pilot.board())
        except (discord.HTTPException,ValueError):
            print('RQ8 queue display refresh pending.',flush=True)

    async def ensure_message(self, key, channel, model, *, ping_ids=()):
        lock = self.message_locks.setdefault(key,asyncio.Lock())
        async with lock:
            # Rebuild after acquiring the lock: an older cycle cannot overwrite
            # a more recent click's roster. No HTTP GET needed for known messages.
            if key == 'board': model = self.pilot.board()
            elif key.startswith('match:'): model = self.pilot.match_model(key.split(':')[1])
            return await self._ensure_message(key,channel,model,ping_ids=ping_ids)

    async def _ensure_message(self, key, channel, model, *, ping_ids=()):
        digest = hashlib.sha256(canonical(model).encode()).hexdigest()
        obj = self.j.get(key)
        if obj:
            if obj['state'] in ('blocked','deleted'):
                return
            require(obj['state'] == 'ready', 'Uncertain Discord creation: '+key+'; stop and reconcile before retrying')
            require(obj['channel_id'] == str(channel.id), 'Discord message moved to another channel')
            if obj['content_hash'] == digest:
                return
            try:
                message = self.message_cache.get(key)
                if message is None:
                    message = await channel.fetch_message(int(obj['object_id']))
                    self.message_cache[key] = message
            except discord.NotFound:
                self.j.record(key,'deleted',error='message_deleted')
                raise ValueError('Pilot message was deleted; stop and restore it before continuing') from None
            require(message.author.id == self.user.id, 'Stored message is not owned by this bot')
            try:
                await message.edit(embeds=embeds(model,key),view=view(model),allowed_mentions=discord.AllowedMentions.none())
            except discord.NotFound:
                self.message_cache.pop(key,None)
                self.j.record(key,'deleted',error='message_deleted')
                raise ValueError('Queue message deleted; operator reconciliation required') from None
            self.j.record(key,'ready',content_hash=digest)
            return
        self.j.begin_create(key,'message')
        try:
            content = ' '.join('<@'+d+'>' for d in ping_ids) or None
            message = await channel.send(content,embeds=embeds(model,key),view=view(model),
                allowed_mentions=discord.AllowedMentions(everyone=False,roles=False,
                    users=[discord.Object(int(d)) for d in ping_ids],replied_user=False))
        except discord.Forbidden:
            self.j.record(key,'blocked',error='discord_forbidden')
            if not key.startswith('dm:'):
                raise
            return
        except BaseException:
            # Unknown remote outcome: never automatically repeat a creation.
            self.j.record(key,'uncertain',error='creation_outcome_unknown')
            raise
        self.message_cache[key] = message
        self.j.record(key,'ready',object_id=str(message.id),channel_id=str(channel.id),content_hash=digest)

    async def ensure_voice(self, mid, guild, category):
        key = 'voice:'+mid
        obj = self.j.get(key)
        if obj:
            require(obj['state'] == 'ready', 'Uncertain voice-channel creation; operator reconciliation required')
            channel = guild.get_channel(int(obj['object_id']))
            require(isinstance(channel,discord.VoiceChannel) and channel.category_id == category.id
                    and channel.name == 'rq2-'+mid, 'Stored pilot voice channel is missing or changed')
            return channel
        members = self.q.db.execute('SELECT discord_id FROM members WHERE match_id=?',(mid,)).fetchall()
        overwrites = {guild.default_role:discord.PermissionOverwrite(view_channel=False),
                      guild.me:discord.PermissionOverwrite(view_channel=True,connect=True,manage_channels=True,manage_roles=True)}
        for did in sorted({r[0] for r in members} | set(self.c['operator_ids'])):
            member = await guild.fetch_member(int(did))
            overwrites[member] = discord.PermissionOverwrite(view_channel=True,connect=True,speak=True)
        # A missing participant aborts before creating any channel.
        self.j.begin_create(key,'voice')
        try:
            channel = await guild.create_voice_channel('rq2-'+mid,category=category,overwrites=overwrites,
                reason='Shadowrun RQ2 private queue pilot '+mid)
        except BaseException:
            self.j.record(key,'uncertain',error='creation_outcome_unknown')
            raise
        self.j.record(key,'ready',object_id=str(channel.id),channel_id=str(channel.id))
        return channel

    async def check_members(self, mid, guild):
        members = self.q.db.execute('SELECT discord_id FROM members WHERE match_id=?',(mid,)).fetchall()
        for row in members:
            did = row[0]
            try:
                member = await guild.fetch_member(int(did))
            except discord.NotFound:
                self.q.link_account(did,self.pilot.stored_account(did),'Player',eligible=False)
                return False
            require(not member.bot, 'Bot accounts are not eligible')
            self.q.link_account(did,self.pilot.resolve_account(did),member.display_name[:100] or 'Player')
        return True

    async def dm(self, mid, did, guild, model):
        key = 'dm:'+mid+':'+did
        obj = self.j.get(key)
        if obj and obj['state'] in ('blocked','deleted'):
            return
        try:
            user = await guild.fetch_member(int(did))
            channel = await user.create_dm()
            await self.ensure_message(key,channel,model)
        except discord.Forbidden:
            if not self.j.get(key):
                self.j.begin_create(key,'message')
            self.j.record(key,'blocked',error='dm_unavailable')

    async def ready_handoff(self, mid):
        self.q.complete_preview(mid)

    async def cycle(self):
        if not self.healthy():
            self.q.tick()
            return
        generation = self.generation
        guild,text,category = self.channels()
        match_text=self.match_channel(guild,text) if self.c.get("match_channel_id") else text
        self.q.tick()
        await self.ensure_message('board',text,self.pilot.board())
        active = [m for m in self.q.state()['matches'] if m['status'] in ('ready_check','start_pending')]
        for m in active:
            mid = m['id']
            if not await self.check_members(mid,guild):
                continue
            voice = await self.ensure_voice(mid,guild,category)
            require(self.healthy() and generation == self.generation, 'Gateway changed during pilot preparation')
            if self.q._match(mid)['status'] not in ('ready_check','start_pending'):
                continue
            self.q.bind_staging(mid,str(voice.id))
            # Public fallback is always created BEFORE attempting personal DMs.
            model = self.pilot.match_model(mid)
            ids = [p['discord_id'] for p in m['members']]
            await self.ensure_message('match:'+mid,match_text,model,ping_ids=ids)
            for did in ids:
                try:
                    await self.dm(mid,did,guild,model)
                except (discord.HTTPException, ValueError, OSError):
                    # One unavailable DM cannot block all other notifications.
                    print('RQ2: DM unavailable; use the match post in the test channel.',flush=True)
            require(self.healthy() and generation == self.generation, 'Gateway changed during notifications')
            if self.q._match(mid)['status'] not in ('ready_check','start_pending'):
                continue
            # Read current cache only NOW, after awaited calls; no cached list from
            # before an HTTP request. VoiceChannel.voice_states works without the
            # privileged member cache. Guild state arrives via ordered Gateway.
            self.q.voice_snapshot(mid,str(voice.id),[str(d) for d in voice.voice_states])
            if self.q._match(mid)['status'] == 'start_pending':
                await self.ready_handoff(mid)
            await self.ensure_message('match:'+mid,match_text,self.pilot.match_model(mid))
        # Refresh old notices from durable state, so restart/decline disables them.
        for obj in self.j.rows('match:'):
            mid = obj['key'].split(':')[1]
            if self.q._match(mid)['status'] not in ('ready_check','start_pending'):
                await self.ensure_message(obj['key'],match_text,self.pilot.match_model(mid))
                for dm in self.j.rows('dm:'+mid+':'):
                    if dm['state'] == 'ready':
                        model = self.pilot.match_model(mid)
                        if dm['content_hash'] == hashlib.sha256(canonical(model).encode()).hexdigest():
                            continue
                        try:
                            channel = await self.fetch_channel(int(dm['channel_id']))
                            await self.ensure_message(dm['key'],channel,model)
                        except discord.HTTPException:
                            pass
        await self.cleanup_voice(guild,category)
        await self.ensure_message('board',text,self.pilot.board())

    async def cleanup_voice(self, guild, category):
        for obj in self.j.rows('voice:'):
            if obj['state'] != 'ready':
                continue
            mid = obj['key'].split(':')[1]
            if self.q._match(mid)['status'] in ('ready_check','start_pending','starting'):
                continue
            self.q.db.execute('INSERT OR IGNORE INTO pilot_closures VALUES(?,?)',(mid,self.q.now()))
            ended = self.q.db.execute('SELECT ended FROM pilot_closures WHERE match_id=?',(mid,)).fetchone()[0]
            if self.q.now()-ended < 60 or not self.healthy():
                continue
            channel = guild.get_channel(int(obj['object_id']))
            if channel is None:
                self.j.record(obj['key'],'deleted')
            elif (isinstance(channel,discord.VoiceChannel) and channel.category_id == category.id
                  and channel.name == 'rq2-'+mid and not channel.voice_states):
                await channel.delete(reason='Completed empty RQ2 pilot channel '+mid)
                self.j.record(obj['key'],'deleted')

    async def on_voice_state_update(self,member,before,after):
        if str(member.guild.id) == self.c['guild_id']: self.wake.set()

    async def coordinator(self):
        await self.wait_until_ready()
        while not self.is_closed():
            self.wake.clear()
            try:
                await self.cycle()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.q.voice_sync_lost()
                # No raw HTTP response/token/config bodies in logs.
                detail = str(e) if isinstance(e,ValueError) else type(e).__name__
                print('RQ2 waiting for recovery: '+detail,flush=True)
            try: await asyncio.wait_for(self.wake.wait(),timeout=1)
            except asyncio.TimeoutError: pass

    async def close(self):
        task = self.loop_task
        if task and task is not asyncio.current_task():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        await super().close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,type=Path)
    parser.add_argument('--state',required=True,type=Path)
    args = parser.parse_args()
    c = read_config(args.config)
    args.state.mkdir(parents=True,exist_ok=True)
    lock = InstanceLock(args.state/'bot.lock')
    pilot = None
    try:
        pilot = Pilot(args.state/'queue.sqlite3',c)
        token = os.environ.get('SHADOWRUN_QUEUE_BOT_TOKEN') or getpass('Discord BOT token (hidden; not saved): ')
        require(bool(token.strip()), 'Bot token is required')
        client = QueueBot(pilot)
        # Dependency logs may contain HTTP error bodies; keep routine bot output
        # narrowly scoped. Never print token, environment or config contents.
        client.run(token.strip(),log_handler=None)
    finally:
        if pilot:
            pilot.q.close()
        lock.close()


if __name__ == '__main__':
    try:
        main()
    except (ValueError,RuntimeError) as e:
        print('RQ2 stopped: '+str(e))
        sys.exit(1)
    except discord.LoginFailure:
        print('RQ2 stopped: Discord rejected the bot token. No token was saved.')
        sys.exit(1)
