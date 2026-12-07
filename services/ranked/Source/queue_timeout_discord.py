"""RQT1 one-hour queue check-in. Discord IO runs outside match coordination."""
import asyncio
import re
import time

import discord
import queue_timeout as policy
from queue_core import require

POLL_SECONDS = 30
REST_TIMEOUT = 12
READY_MARKER = 'RQT1 queue timeout ready: 3600 seconds plus 300 seconds grace.'


def reminder_view(token):
    view = discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label='Stay in Queue', style=discord.ButtonStyle.success,
                                   custom_id='rqt1:stay:'+token))
    view.add_item(discord.ui.Button(label='Leave Queue', style=discord.ButtonStyle.secondary,
                                   custom_id='rqt1:leave:'+token))
    return view


def terminal_text(state):
    return {
        'renewed': 'You are still in the ranked queue. Your place was kept; your next check-in is in one hour.',
        'left': 'You left the ranked queue. You can join again whenever you are ready.',
        'expired': 'You were removed from the ranked queue because the five-minute check-in expired. Use Join Queue to return whenever you are ready.',
        'assigned': 'You have been assigned to a ranked match. Follow its ready check or match instructions.',
        'removed': 'You are no longer waiting in this queue. Use Join Queue if you want to queue again.',
        'superseded': 'This reminder was replaced after the bot reconnected. Use your latest reminder; this message cannot change your queue entry.',
    }.get(state, 'This queue reminder is no longer active.')


class QueueTimeoutMixin:
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        policy.initialize(self.q)
        self.timeout_task = None
        self.timeout_next = 0
        self.timeout_recover = True

    async def setup_hook(self):
        # AdminCommandsMixin syncs the registered guild commands first.
        await super().setup_hook()
        print(READY_MARKER, flush=True)

    async def on_ready(self):
        self.timeout_recover = True
        self.timeout_next = 0
        await super().on_ready()

    async def on_disconnect(self):
        self.timeout_recover = True
        self.timeout_next = 0
        await super().on_disconnect()

    async def on_resumed(self):
        self.timeout_recover = True
        self.timeout_next = 0
        await super().on_resumed()

    async def cycle(self):
        # A separate task can await Discord without delaying an accepted match.
        # SQLite operations are synchronous and short; none span an await.
        if self.healthy() and (self.timeout_task is None or self.timeout_task.done()):
            if self.timeout_recover:
                policy.restart(self.q)
                self.timeout_recover = False
            if time.monotonic() >= self.timeout_next:
                self.timeout_next = time.monotonic() + POLL_SECONDS
                self.timeout_task = asyncio.create_task(self.timeout_cycle(), name='rqt1-check-in')
        await super().cycle()

    def timeout_healthy(self, generation):
        return self.healthy() and not self.timeout_recover and self.generation == generation

    async def timeout_cycle(self):
        generation = self.generation
        try:
            if not self.timeout_healthy(generation): return
            policy.reconcile(self.q)
            expired = policy.expire(self.q)
            if expired: self.wake.set()
            # Terminal edits carry no mentions and are bounded per pass.
            for record in policy.pending_updates(self.q, limit=8):
                if not self.timeout_healthy(generation): return
                await self.timeout_update(record)
            for record in policy.due(self.q, limit=4):
                if not self.timeout_healthy(generation): return
                claimed = policy.claim(self.q, record['token'])
                if claimed: await self.timeout_send(claimed, generation)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Never expose request bodies, tokens or player-specific REST errors.
            print('RQT1 queue check-in deferred: '+type(exc).__name__, flush=True)

    async def timeout_send(self, record, generation):
        token = record['token']
        sent_attempted = False
        try:
            guild, channel, _ = self.channels()
            member = guild.get_member(int(record['discord_id']))
            if member is None:
                member = await asyncio.wait_for(guild.fetch_member(int(record['discord_id'])), REST_TIMEOUT)
            require(not member.bot, 'A bot cannot receive a queue check-in')
            content = ('You have been waiting in the ranked queue for one hour. '
                       'Choose Stay in Queue within five minutes to keep your place, '
                       'or Leave Queue if you are done.')
            try:
                dm = await asyncio.wait_for(member.create_dm(), REST_TIMEOUT)
                if not self.timeout_healthy(generation):
                    policy.delivery_failed(self.q, token)
                    return
                sent_attempted = True
                message = await asyncio.wait_for(dm.send(content, view=reminder_view(token),
                    allowed_mentions=discord.AllowedMentions.none()), REST_TIMEOUT)
            except discord.Forbidden:
                # A definite permission failure is safe to fall back from.
                sent_attempted = False
                if not self.timeout_healthy(generation):
                    policy.delivery_failed(self.q, token)
                    return
                sent_attempted = True
                message = await asyncio.wait_for(channel.send('<@'+record['discord_id']+'> '+content,
                    view=reminder_view(token), allowed_mentions=discord.AllowedMentions(
                        everyone=False, roles=False, users=[discord.Object(id=int(record['discord_id']))],
                        replied_user=False)), REST_TIMEOUT)
            # Preserve the reference even if a match/clear happened during send.
            delivered = policy.delivered(self.q, token, str(message.channel.id), str(message.id))
            if delivered and delivered['state'] != 'warned':
                await self.timeout_update(delivered)
        except discord.Forbidden:
            policy.delivery_failed(self.q, token)
        except asyncio.CancelledError:
            policy.delivery_failed(self.q, token, uncertain=sent_attempted)
            raise
        except Exception as exc:
            policy.delivery_failed(self.q, token, uncertain=sent_attempted)
            print('RQT1 reminder delivery deferred: '+type(exc).__name__, flush=True)

    async def timeout_update(self, record):
        if not record.get('channel_id') or not record.get('message_id'): return
        try:
            channel = self.get_channel(int(record['channel_id']))
            if channel is None:
                channel = await asyncio.wait_for(self.fetch_channel(int(record['channel_id'])), REST_TIMEOUT)
            message = await asyncio.wait_for(channel.fetch_message(int(record['message_id'])), REST_TIMEOUT)
            require(self.user is not None and message.author.id == self.user.id, 'Reminder is not owned by this bot')
            await asyncio.wait_for(message.edit(content=terminal_text(record['state']), view=None,
                allowed_mentions=discord.AllowedMentions.none()), REST_TIMEOUT)
            policy.updated(self.q, record['token'])
        except (discord.NotFound, discord.Forbidden):
            # Missing/inaccessible notices cannot change durable queue state.
            policy.updated(self.q, record['token'])
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print('RQT1 reminder update deferred: '+type(exc).__name__, flush=True)

    async def on_interaction(self, interaction):
        custom = (interaction.data or {}).get('custom_id', '')
        if (interaction.type != discord.InteractionType.component
                or not isinstance(custom, str) or not custom.startswith('rqt1:')):
            return await super().on_interaction(interaction)
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            match = re.fullmatch(r'rqt1:(stay|leave):([0-9a-f]{32})', custom)
            require(match is not None, 'This queue reminder is invalid.')
            require(self.healthy() and not self.timeout_recover, 'Discord is reconnecting. Please try again shortly.')
            require(interaction.guild_id in (None, int(self.c['guild_id'])), 'Use this reminder in the Shadowrun server or its direct message.')
            message = interaction.message
            require(message is not None and self.user is not None and message.author.id == self.user.id,
                    'This reminder does not belong to the ranked bot.')
            generation = self.generation
            guild, _, _ = self.channels()
            member = interaction.user if (isinstance(interaction.user, discord.Member)
                and interaction.guild_id == guild.id) else await asyncio.wait_for(
                    guild.fetch_member(interaction.user.id), REST_TIMEOUT)
            require(not member.bot, 'Bot accounts cannot join the queue.')
            require(self.timeout_healthy(generation), 'Discord reconnected during this request. Please try again.')
            reply = policy.act(self.q, match[2], str(member.id), str(interaction.id), match[1],
                               str(interaction.channel_id), str(message.id))
        except discord.NotFound:
            reply = 'Join the Shadowrun Discord server before using this queue.'
        except (discord.HTTPException, asyncio.TimeoutError):
            reply = 'Could not verify Discord membership. Please try again shortly.'
        except ValueError as exc:
            reply = str(exc)
        except Exception as exc:
            print('RQT1 check-in action deferred: '+type(exc).__name__, flush=True)
            reply = 'Your check-in could not be confirmed. Check the queue before trying again.'
        self.timeout_next = 0
        self.wake.set()
        await interaction.followup.send(reply, ephemeral=True, allowed_mentions=discord.AllowedMentions.none())

    async def close(self):
        task = self.timeout_task
        if task and task is not asyncio.current_task() and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await super().close()
