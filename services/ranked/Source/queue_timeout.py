"""RQT1 waiting-player presence leases. No Discord, game or rating IO.

Only a successfully delivered reminder starts the five-minute grace period.
Ticket and reminder identities are immutable: old messages cannot recreate an
entry, clear a newer ticket, or affect players reserved by a ready check.
"""
import re
import uuid
from queue_core import require, snowflake

WAIT_SECONDS = 3600
GRACE_SECONDS = 300
RETRY_SECONDS = 60
RETENTION_SECONDS = 7 * 86400
ACTIVE = ('pending', 'sending', 'warned', 'uncertain')
TERMINAL = ('renewed', 'left', 'expired', 'assigned', 'removed', 'superseded')


def initialize(q):
    """Additive schema; call once when the bot starts, before normal processing."""
    with q.transaction():
        q.db.execute('''CREATE TABLE IF NOT EXISTS rqt1_leases(
          ticket INTEGER PRIMARY KEY, discord_id TEXT NOT NULL UNIQUE,
          due_utc REAL NOT NULL, token TEXT)''')
        q.db.execute('''CREATE TABLE IF NOT EXISTS rqt1_reminders(
          token TEXT PRIMARY KEY, ticket INTEGER NOT NULL, discord_id TEXT NOT NULL,
          state TEXT NOT NULL, created_utc REAL NOT NULL, updated_utc REAL NOT NULL,
          retry_utc REAL NOT NULL, channel_id TEXT, message_id TEXT,
          deadline_utc REAL, dirty INTEGER NOT NULL DEFAULT 0)''')
        q.db.execute('''CREATE TABLE IF NOT EXISTS rqt1_receipts(
          interaction_id TEXT PRIMARY KEY, actor TEXT NOT NULL, token TEXT NOT NULL,
          choice TEXT NOT NULL, channel_id TEXT NOT NULL, message_id TEXT NOT NULL,
          reply TEXT NOT NULL, created_utc REAL NOT NULL)''')
        q.db.execute('CREATE INDEX IF NOT EXISTS rqt1_reminder_outbox ON rqt1_reminders(dirty,updated_utc)')
        q.db.execute('CREATE INDEX IF NOT EXISTS rqt1_reminder_ticket ON rqt1_reminders(ticket,state)')
        # Any queue writer, including /clear-queue and _pump, invalidates the
        # lease atomically. This also protects assignment -> requeue races
        # occurring entirely between the periodic reminder scans.
        q.db.execute('''CREATE TRIGGER IF NOT EXISTS rqt1_entry_removed AFTER DELETE ON entries
          BEGIN
            UPDATE rqt1_reminders SET state='removed',
              updated_utc=CAST(strftime('%s','now') AS REAL),
              dirty=CASE WHEN message_id IS NULL THEN 0 ELSE 1 END
              WHERE ticket=OLD.ticket AND state IN ('pending','sending','warned','uncertain');
            DELETE FROM rqt1_leases WHERE ticket=OLD.ticket;
          END''')
        q.db.execute('DROP TRIGGER IF EXISTS rqt1_entry_assigned')
        q.db.execute('''CREATE TRIGGER rqt1_entry_assigned AFTER UPDATE OF match_id ON entries
          WHEN NEW.match_id IS NOT NULL
          BEGIN
            UPDATE rqt1_reminders SET state='assigned',
              updated_utc=CAST(strftime('%s','now') AS REAL),
              dirty=CASE WHEN message_id IS NULL THEN 0 ELSE 1 END
              WHERE ticket=OLD.ticket AND state IN ('pending','sending','warned','uncertain');
            DELETE FROM rqt1_leases WHERE ticket=OLD.ticket;
          END''')


def _valid_token(token):
    return isinstance(token, str) and re.fullmatch('[0-9a-f]{32}', token) is not None


def get(q, token):
    require(_valid_token(token), 'Invalid queue reminder')
    row = q.db.execute('SELECT * FROM rqt1_reminders WHERE token=?', (token,)).fetchone()
    return dict(row) if row else None


def _waiting(q, row):
    return q.db.execute('''SELECT 1 FROM entries e JOIN rqt1_leases l ON l.ticket=e.ticket
      WHERE e.ticket=? AND e.discord_id=? AND e.match_id IS NULL
      AND l.discord_id=e.discord_id AND l.token=?''',
      (row['ticket'], row['discord_id'], row['token'])).fetchone() is not None


def _finish(q, token, state):
    require(state in TERMINAL, 'Invalid reminder completion')
    q.db.execute('''UPDATE rqt1_reminders SET state=?,updated_utc=?,
      dirty=CASE WHEN message_id IS NULL THEN 0 ELSE 1 END WHERE token=?''',
      (state, q.now(), token))


def _reconcile(q):
    now = q.now()
    stale = q.db.execute('''SELECT r.* FROM rqt1_leases l
      JOIN rqt1_reminders r ON r.token=l.token
      LEFT JOIN entries e ON e.ticket=l.ticket AND e.discord_id=l.discord_id
      WHERE e.ticket IS NULL OR e.match_id IS NOT NULL''').fetchall()
    for row in stale:
        if row['state'] in ACTIVE:
            assigned = q.db.execute('SELECT match_id FROM entries WHERE ticket=?', (row['ticket'],)).fetchone()
            _finish(q, row['token'], 'assigned' if assigned and assigned[0] is not None else 'removed')
    q.db.execute('''DELETE FROM rqt1_leases WHERE NOT EXISTS (
      SELECT 1 FROM entries e WHERE e.ticket=rqt1_leases.ticket
      AND e.discord_id=rqt1_leases.discord_id AND e.match_id IS NULL)''')
    q.db.execute('''INSERT OR IGNORE INTO rqt1_leases(ticket,discord_id,due_utc,token)
      SELECT ticket,discord_id,joined+?,NULL FROM entries WHERE match_id IS NULL''', (WAIT_SECONDS,))
    # Old completed messages are no longer actionable even after their record
    # is pruned. Pending edits are bounded to seven days as well.
    q.db.execute('''DELETE FROM rqt1_reminders WHERE state NOT IN
      ('pending','sending','warned','uncertain') AND updated_utc<?''', (now-RETENTION_SECONDS,))
    q.db.execute('DELETE FROM rqt1_receipts WHERE created_utc<?', (now-RETENTION_SECONDS,))


def reconcile(q):
    with q.transaction():
        _reconcile(q)


def restart(q):
    """Rearm prior warnings after a bot/Gateway outage; never expire offline."""
    with q.transaction():
        _reconcile(q)
        rows = q.db.execute('''SELECT r.* FROM rqt1_leases l
          JOIN rqt1_reminders r ON r.token=l.token''').fetchall()
        for row in rows:
            if row['state'] in ACTIVE:
                _finish(q, row['token'], 'superseded')
                q.db.execute('UPDATE rqt1_leases SET token=NULL,due_utc=MIN(due_utc,?) WHERE ticket=?',
                             (q.now(), row['ticket']))


def due(q, limit=8):
    require(type(limit) is int and 1 <= limit <= 100, 'Invalid reminder batch size')
    with q.transaction():
        _reconcile(q)
        now = q.now()
        leases = q.db.execute('''SELECT * FROM rqt1_leases WHERE token IS NULL
          AND due_utc<=? ORDER BY due_utc,ticket LIMIT ?''', (now, limit)).fetchall()
        for lease in leases:
            token = uuid.uuid4().hex
            q.db.execute('INSERT INTO rqt1_reminders VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                         (token,lease['ticket'],lease['discord_id'],'pending',now,now,now,None,None,None,0))
            q.db.execute('UPDATE rqt1_leases SET token=? WHERE ticket=?', (token,lease['ticket']))
        rows = q.db.execute('''SELECT r.* FROM rqt1_reminders r
          JOIN rqt1_leases l ON l.token=r.token WHERE r.state='pending'
          AND r.retry_utc<=? ORDER BY r.created_utc,r.ticket LIMIT ?''', (now,limit)).fetchall()
        return [dict(row) for row in rows]


def claim(q, token):
    with q.transaction():
        row = get(q, token)
        if (not row or row['state'] != 'pending' or row['retry_utc'] > q.now()
                or not _waiting(q,row)):
            return None
        q.db.execute("UPDATE rqt1_reminders SET state='sending',updated_utc=? WHERE token=?", (q.now(),token))
        return get(q,token)


def delivered(q, token, channel_id, message_id):
    require(snowflake(channel_id) and snowflake(message_id), 'Invalid reminder message identity')
    with q.transaction():
        row = get(q,token)
        if not row:
            return None
        if row['message_id'] is not None:
            require((row['channel_id'],row['message_id'])==(channel_id,message_id), 'Reminder already bound to another message')
            return row
        require(row['state'] != 'pending', 'Reminder was not claimed')
        q.db.execute('UPDATE rqt1_reminders SET channel_id=?,message_id=?,updated_utc=? WHERE token=?',
                     (channel_id,message_id,q.now(),token))
        if row['state'] == 'sending' and _waiting(q,row):
            q.db.execute("UPDATE rqt1_reminders SET state='warned',deadline_utc=?,dirty=0 WHERE token=?",
                         (q.now()+GRACE_SECONDS,token))
            q.event('queue_presence_warning',None,{'discord_id':row['discord_id'],'ticket':row['ticket'],
                    'token':token,'deadline_utc':q.now()+GRACE_SECONDS})
        else:
            if row['state'] in ACTIVE:
                _finish(q,token,'removed')
            q.db.execute('UPDATE rqt1_reminders SET dirty=1 WHERE token=?', (token,))
        return get(q,token)


def delivery_failed(q, token, uncertain=False):
    require(type(uncertain) is bool, 'Invalid delivery failure')
    with q.transaction():
        row = get(q,token)
        if not row or row['state'] != 'sending':
            return row
        q.db.execute('''UPDATE rqt1_reminders SET state=?,retry_utc=?,updated_utc=? WHERE token=?''',
                     ('uncertain' if uncertain else 'pending',q.now()+RETRY_SECONDS,q.now(),token))
        return get(q,token)


def _expire_one(q,row):
    if row['state'] != 'warned' or row['deadline_utc'] is None or row['deadline_utc'] > q.now() or not _waiting(q,row):
        return False
    _finish(q,row['token'],'expired')
    removed=q.db.execute('DELETE FROM entries WHERE ticket=? AND discord_id=? AND match_id IS NULL',
                         (row['ticket'],row['discord_id'])).rowcount
    require(removed==1,'Queue entry changed during expiry')
    q.event('queue_presence_expired',None,{'discord_id':row['discord_id'],'ticket':row['ticket'],'token':row['token']})
    return True


def expire(q):
    with q.transaction():
        _reconcile(q)
        rows=q.db.execute("SELECT * FROM rqt1_reminders WHERE state='warned' AND deadline_utc<=? ORDER BY deadline_utc,ticket",(q.now(),)).fetchall()
        return [get(q,row['token']) for row in rows if _expire_one(q,row)]


def act(q, token, actor, interaction_id, choice, channel_id, message_id):
    require(snowflake(actor) and snowflake(interaction_id) and snowflake(channel_id)
            and snowflake(message_id) and _valid_token(token), 'Invalid reminder interaction')
    require(choice in ('stay','leave'), 'Unknown reminder choice')
    with q.transaction():
        old=q.db.execute('SELECT * FROM rqt1_receipts WHERE interaction_id=?',(interaction_id,)).fetchone()
        if old:
            require((old['actor'],old['token'],old['choice'],old['channel_id'],old['message_id'])
                    ==(actor,token,choice,channel_id,message_id),'Interaction receipt mismatch')
            return old['reply']
        row=get(q,token)
        require(row is not None and row['discord_id']==actor,'This reminder belongs to another player or is no longer available.')
        require(not (row['state'] in ('sending','uncertain') and row['message_id'] is None),
                'Reminder delivery is still being confirmed. Please try again shortly.')
        require((row['channel_id'],row['message_id'])==(channel_id,message_id),'This is not the current queue reminder.')
        if row['state'] != 'warned' or not _waiting(q,row):
            reply='This reminder is no longer active. Check the queue; use Join Queue if you want to join again.'
        elif row['deadline_utc'] is None or row['deadline_utc']<=q.now():
            _expire_one(q,row)
            reply='Your queue reminder expired and you were removed from the waiting queue. You can use Join Queue again.'
        elif choice=='stay':
            _finish(q,token,'renewed')
            q.db.execute('UPDATE rqt1_leases SET token=NULL,due_utc=? WHERE ticket=? AND token=?',
                         (q.now()+WAIT_SECONDS,row['ticket'],token))
            q.event('queue_presence_renewed',None,{'discord_id':actor,'ticket':row['ticket'],'token':token})
            reply='You are still in the queue, in the same position. Your next check will be in one hour.'
        else:
            _finish(q,token,'left')
            removed=q.db.execute('DELETE FROM entries WHERE ticket=? AND discord_id=? AND match_id IS NULL',
                                 (row['ticket'],actor)).rowcount
            require(removed==1,'Queue entry changed while leaving')
            q.event('queue_presence_left',None,{'discord_id':actor,'ticket':row['ticket'],'token':token})
            reply='You left the waiting queue. You can join again whenever you are ready.'
        q.db.execute('INSERT INTO rqt1_receipts VALUES(?,?,?,?,?,?,?,?)',
                     (interaction_id,actor,token,choice,channel_id,message_id,reply,q.now()))
        return reply


def pending_updates(q, limit=8):
    require(type(limit) is int and 1<=limit<=100,'Invalid notification batch size')
    rows=q.db.execute('''SELECT * FROM rqt1_reminders WHERE dirty=1 AND message_id IS NOT NULL
      AND state NOT IN ('pending','sending','warned','uncertain') ORDER BY updated_utc,token LIMIT ?''',(limit,)).fetchall()
    return [dict(row) for row in rows]


def updated(q, token):
    with q.transaction():
        row=get(q,token)
        if row and row['state'] in TERMINAL:
            q.db.execute('UPDATE rqt1_reminders SET dirty=0 WHERE token=?',(token,))
