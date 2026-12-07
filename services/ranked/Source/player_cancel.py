"""Roster-scoped cancellation votes on ranked Discord match cards."""
import re

import discord

import cancel_match
from account_links import read_json
from local_transport import BUS
from queue_core import require, snowflake

PREFIX = 'ranked:cancel-vote:'
WINDOW_SECONDS = 120
REQUIRED = 2


def initialize(q):
    q.db.execute('''CREATE TABLE IF NOT EXISTS ranked_cancel_votes(
        match_id TEXT NOT NULL, discord_id TEXT NOT NULL, interaction_id TEXT NOT NULL, deadline REAL NOT NULL,
        PRIMARY KEY(match_id,discord_id),
        FOREIGN KEY(match_id,discord_id) REFERENCES members(match_id,discord_id) ON DELETE CASCADE)''')


def available(pilot, mid):
    q = pilot.q
    status = q._match(mid)['status']
    if status not in ('ready_check', 'start_pending', 'starting') or cancel_match.row(q, mid):
        return False
    run = pilot.launch_record(mid)
    if run and run['phase'] in ('completed', 'closed_review'):
        return False
    if status != 'starting':
        return True
    # The worker can publish an award before the Discord bot has finished processing its report.
    # The worker also serializes final votes with Elo in the ledger itself.
    try:
        award = read_json(BUS/'responses'/(mid+'.award.json'), owner=0, limit=2*1024*1024)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    return (isinstance(award, dict) and award.get('match_id') == mid and
            award.get('schema') == 'shadowrun.ranked.series-map.v1' and award.get('rank_updates') is False)


def votes(q, mid, at):
    return q.db.execute('''SELECT v.discord_id, v.interaction_id, v.deadline, m.team
        FROM ranked_cancel_votes v JOIN members m USING(match_id,discord_id)
        WHERE v.match_id=? AND v.deadline>? ORDER BY v.rowid''', (mid, at)).fetchall()


def counts(rows):
    return [sum(row['team'] == side for row in rows) for side in (0, 1)]


def submit_if_passed(pilot, mid, rows):
    q = pilot.q
    if q._match(mid)['status'] == 'ready_check' or min(counts(rows)) < REQUIRED:
        return False
    last = rows[-1]
    cancel_match.request_locked(pilot, mid, last['discord_id'], last['interaction_id'],
                                'Two players from each team voted to cancel.', by_players=True)
    q.event('player_cancel_quorum', mid, {'voters': [[r['discord_id'], r['team']] for r in rows]})
    q.db.execute('DELETE FROM ranked_cancel_votes WHERE match_id=?', (mid,))
    return True


def settle_locked(pilot, mid):
    # Team assignment is committed in the queue's existing start transaction. Check its
    # timestamp so votes that passed then still count if the bot restarted before handoff.
    q = pilot.q
    assigned = q.db.execute("""SELECT created FROM events WHERE match_id=? AND kind='server_start_requested'
                                ORDER BY id DESC LIMIT 1""", (mid,)).fetchone()
    if assigned:
        return submit_if_passed(pilot, mid, votes(q, mid, assigned[0]))
    return False


def settle_before_launch(pilot, mid):
    q = pilot.q
    with q.transaction():
        if cancel_match.handoff_blocked(q, mid):
            return True
        return q._match(mid)['status'] == 'start_pending' and settle_locked(pilot, mid)


def toggle(pilot, mid, actor, interaction_id):
    q = pilot.q
    require(snowflake(actor) and snowflake(interaction_id), 'Invalid vote identity.')
    with q.transaction():
        old = q.db.execute('SELECT reply FROM interaction_receipts WHERE id=?', (interaction_id,)).fetchone()
        if old:
            return old[0]
        require(q.db.execute('SELECT 1 FROM members WHERE match_id=? AND discord_id=?', (mid, actor)).fetchone(),
                'Only players on this match roster can vote.')
        require(available(pilot, mid), 'Voting for this match is closed.')
        if q._match(mid)['status'] == 'start_pending' and settle_locked(pilot, mid):
            reply = 'Both teams voted to cancel.'
        else:
            now = q.now()
            q.db.execute('DELETE FROM ranked_cancel_votes WHERE match_id=? AND deadline<=?', (mid, now))
            removed = q.db.execute('DELETE FROM ranked_cancel_votes WHERE match_id=? AND discord_id=?',
                                   (mid, actor)).rowcount
            if removed:
                reply = 'Your cancellation vote was withdrawn.'
            else:
                current = votes(q, mid, now)
                deadline = current[0]['deadline'] if current else now + WINDOW_SECONDS
                q.db.execute('INSERT INTO ranked_cancel_votes VALUES(?,?,?,?)', (mid, actor, interaction_id, deadline))
                if submit_if_passed(pilot, mid, votes(q, mid, now)):
                    reply = 'Both teams voted to cancel. Check the match card for confirmation.'
                else:
                    reply = 'Your vote was counted. Click again to withdraw before the vote passes.'
        q.db.execute('INSERT INTO interaction_receipts VALUES(?,?)', (interaction_id, reply))
    return reply


def decorate(pilot, mid, model):
    if not available(pilot, mid):
        return model
    q = pilot.q
    rows = votes(q, mid, q.now())
    if q._match(mid)['status'] == 'ready_check':
        line = 'Cancel votes count once teams are assigned.'
        if rows:
            line = f'{len(rows)} voted to cancel. Votes count once teams are assigned.'
    else:
        rna, lineage = counts(rows)
        line = f'Cancel votes · RNA {min(rna, REQUIRED)}/2 · Lineage {min(lineage, REQUIRED)}/2'
    if rows:
        line += f" · Expires <t:{int(rows[0]['deadline'])}:R>"
    return {**model, 'buttons': [*model['buttons'], ('Vote to Cancel', PREFIX+mid, 'danger')],
            'description': model['description']+'\n\n'+line}


class VoteInteractionMixin:
    async def _ensure_message(self, key, channel, model, **kwargs):
        # QueueBot already rebuilds public match cards inside its per-message lock.
        # Rebuild the DM mirror there as well, in case an award arrived while it waited.
        if key.startswith('dm:'):
            model = self.pilot.match_model(key.split(':', 2)[1])
        return await super()._ensure_message(key, channel, model, **kwargs)

    async def on_interaction(self, interaction):
        custom = (interaction.data or {}).get('custom_id', '')
        if (interaction.type != discord.InteractionType.component or not isinstance(custom, str)
                or not custom.startswith(PREFIX)):
            return await super().on_interaction(interaction)
        await interaction.response.defer(thinking=False)
        mid = custom[len(PREFIX):]
        actor = str(interaction.user.id)
        try:
            message = interaction.message
            require(self.healthy(), 'Discord is reconnecting. Please try again shortly.')
            require(re.fullmatch('[a-f0-9]{32}', mid) and message and self.user
                    and not message.flags.ephemeral and message.author.id == self.user.id and not interaction.user.bot,
                    'Use the official match card.')
            channel = str(interaction.channel_id)
            if interaction.guild_id is None:
                key = 'dm:'+mid+':'+actor
            else:
                require(str(interaction.guild_id) == self.c['guild_id']
                        and channel == (self.c.get('match_channel_id') or self.c['queue_channel_id']),
                        'Use the official match card.')
                key = 'match:'+mid
            card = self.j.get(key)
            require(card and card['state'] == 'ready' and card['object_id'] == str(message.id)
                    and card['channel_id'] == channel, 'Use the current match card.')
            reply = toggle(self.pilot, mid, actor, str(interaction.id))
        except ValueError as exc:
            reply = str(exc)
        self.wake.set()
        await interaction.followup.send(reply, ephemeral=True, allowed_mentions=discord.AllowedMentions.none())
