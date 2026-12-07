"""Public ranked board with one membership toggle per format."""
import hashlib

import discord

import queue_maps
import ranked_queues
from queue_core import canonical, require


JOIN_ACTIONS = {'2v2': 'rq2:join2v2', '4v4': 'rq2:join', '4v4-bo3': 'rq2:join3'}


def board_model(q):
    lines = []
    if q.db.execute("SELECT value FROM meta WHERE key='pairing_paused'").fetchone()[0]:
        lines.append('**Match pairing is paused.**\n')
    for mode in JOIN_ACTIONS:
        players = q.db.execute(
            'SELECT c.discord_id FROM ranked_queue_choices c JOIN entries e USING(discord_id) '
            'WHERE c.format=? AND e.match_id IS NULL ORDER BY c.ticket', (mode,)
        ).fetchall()
        opening = ranked_queues.opening_count(q, mode)
        waiting = len(players)
        if opening is None:
            status = f'{waiting} waiting · map pool unavailable'
        elif mode == '2v2':
            status = f'{waiting}/{opening} waiting'
        elif waiting >= opening:
            status = f'{waiting} waiting · ready-check minimum {opening}'
        else:
            status = f'{waiting}/{opening} to open ready check'
        lines.append(f'**{ranked_queues.LABELS[mode]}**  ·  {status}')
        if players:
            names = ' '.join(f'<@{row[0]}>' for row in players[:24])
            if len(players) > 24:
                names += f'  +{len(players) - 24} more'
            lines.append(names)
        if mode == '4v4-bo3' and opening == 12:
            lines.append('The current map list has fewer than three different maps. BO3 opens at 6v6 using the full-size rotation.')
    return {'title': 'Shadowrun Ranked Queue', 'description': '\n'.join(lines),
            'map_list': queue_maps.model(q),
            'fields': [{'name': 'How to play', 'value': '\n'.join((
                '• Click a format to join or leave. **Leave All** clears all your queues.',
                '• **Accept** within **3 minutes**. Voice is optional.',
                '• BO1 and BO3 normally open at 8 players. While players accept, each extra pair adds one player per team, up to 8v8.',
                '• Use the launcher. Refresh the server list. Join by match number.',
                '• After 1 hour in queue, confirm within 5 minutes to stay.'))}],
            'buttons': [('Join 2v2', 'rqb2:toggle:2v2', 'success'),
                        ('BO1 4v4–8v8', 'rqb2:toggle:4v4', 'success'),
                        ('BO3 4v4–8v8', 'rqb2:toggle:4v4-bo3', 'success'),
                        ('Leave All', 'rq2:leave', 'secondary')]}


def choice(q, actor, mode):
    return q.db.execute(
        'SELECT c.ticket,e.match_id FROM ranked_queue_choices c JOIN entries e USING(discord_id) '
        'WHERE c.discord_id=? AND c.format=?', (actor, mode)
    ).fetchone()


def leave_ticket(q, actor, mode, ticket):
    q.tick()
    with q.transaction():
        current = choice(q, actor, mode)
        require(current and current['ticket'] == ticket, 'This queue entry has ended. Check the ranked board for your current queues.')
        mid = current['match_id']
        require(not mid or ranked_queues.mode_of(q, mid) != mode,
                'Your match has already been called. Use the match post for your ready check or game details.')
        q.db.execute('DELETE FROM ranked_queue_choices WHERE discord_id=? AND format=? AND ticket=?',
                     (actor, mode, ticket))
        if not mid:
            remaining = q.db.execute('SELECT ticket,joined FROM ranked_queue_choices WHERE discord_id=? '
                                     'ORDER BY ticket LIMIT 1', (actor,)).fetchone()
            if remaining:
                q.db.execute('UPDATE entries SET ticket=?,joined=? WHERE discord_id=?', (*remaining, actor))
            else:
                q.db.execute('DELETE FROM entries WHERE discord_id=?', (actor,))
        q.event('queue_left', mid, {'discord_id': actor, 'format': mode, 'ticket': ticket})
        q._pump()
    return 'You left **' + ranked_queues.LABELS[mode] + '**.'


class RankedBoardMixin:
    async def ensure_message(self, key, channel, model, **kwargs):
        await super().ensure_message(key, channel, model, **kwargs)
        if key == 'board' and not getattr(self, '_queue_board_verified', False):
            board = self.j.get(key)
            digest = hashlib.sha256(canonical(self.pilot.board()).encode()).hexdigest()
            if board and board['state'] == 'ready' and board['content_hash'] == digest:
                self._queue_board_verified = True
                print('Ranked queue board verified: compact guide and format toggles.', flush=True)

    async def on_interaction(self, interaction):
        custom = (interaction.data or {}).get('custom_id', '')
        if interaction.type != discord.InteractionType.component or not isinstance(custom, str):
            return await super().on_interaction(interaction)
        if custom.startswith('rqb:'):
            await interaction.response.send_message('Use the updated ranked board. Click a format to join or leave it.',
                                                    ephemeral=True)
            return
        if not custom.startswith('rqb2:'):
            return await super().on_interaction(interaction)

        mode = custom.removeprefix('rqb2:toggle:')
        message = interaction.message
        board = self.j.get('board')
        origin = {'guild_id': str(interaction.guild_id), 'channel_id': str(interaction.channel_id),
                  'message_id': str(message.id) if message else ''}
        if not (mode in JOIN_ACTIONS and message and not message.flags.ephemeral and self.user
                and message.author.id == self.user.id and not interaction.user.bot
                and origin['guild_id'] == self.c['guild_id'] and origin['channel_id'] == self.c['queue_channel_id']
                and board and board['state'] == 'ready' and board['object_id'] == origin['message_id']
                and board['channel_id'] == origin['channel_id']):
            await interaction.response.send_message('Use the current ranked queue board.', ephemeral=True)
            return

        # Acknowledge silently. The shared roster shows the result of a successful click.
        await interaction.response.defer(thinking=False)
        actor = str(interaction.user.id)
        try:
            require(self.healthy(), 'Discord is reconnecting. Please try again shortly.')
            # A replay must never reverse an action. Record receipt before any queue mutation.
            with self.q.transaction():
                first = self.q.db.execute('INSERT OR IGNORE INTO interaction_receipts VALUES(?,?)',
                    (str(interaction.id), 'Ranked queue toggle received.')).rowcount
            if not first:
                return
            self.q.tick()
            member = interaction.user
            if not isinstance(member, discord.Member) and not choice(self.q, actor, mode):
                generation = self.generation
                guild, _, _ = self.channels()
                member = await guild.fetch_member(member.id)
                require(not member.bot and self.healthy() and generation == self.generation,
                        'Could not confirm Discord membership. Try again shortly.')
            # No await between reading the current choice and applying the click.
            current = choice(self.q, actor, mode)
            if current:
                leave_ticket(self.q, actor, mode, current['ticket'])
            else:
                self.pilot.command(JOIN_ACTIONS[mode], actor, origin, member_name=member.display_name)
        except discord.HTTPException:
            await interaction.followup.send('Could not verify Discord membership. Try again shortly.', ephemeral=True)
        except ValueError as exc:
            await interaction.followup.send(str(exc), ephemeral=True)
        finally:
            self.wake.set()
