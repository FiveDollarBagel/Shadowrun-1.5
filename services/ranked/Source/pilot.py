"""Discord-independent policy, UI models and durable object journal for RQ2.

Only the real Gateway adapter may construct authenticated interaction origins.
All pilot inputs are allowlisted. Hosted RQ6 requires a verified ID resolver.
"""
import hashlib
import json
import re
from pathlib import Path
from queue_core import Queue, canonical, require, snowflake, valid_player_id


def read_config(path):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Duplicate configuration key')
            result[key] = value
        return result
    raw = Path(path).read_bytes()
    require(len(raw) < 65536, 'Configuration too large')
    return validate_config(json.loads(raw, object_pairs_hook=pairs))


def validate_config(c):
    automatic = c.get('account_source') == 'launcher_auth' if isinstance(c,dict) else False
    fields = {'guild_id', 'queue_channel_id', 'voice_category_id', 'operator_ids', 'queue_size', 'pilot_only'}
    fields.add('account_source' if automatic else 'test_accounts')
    require(isinstance(c, dict) and fields<=set(c)<=fields|{'match_channel_id','max_active_matches','return_voice_channel_id'}, 'Invalid configuration fields')
    require(type(c.get('max_active_matches',1)) is int and 1<=c.get('max_active_matches',1)<=2,'Invalid test server capacity')
    require(snowflake(c.get('match_channel_id',c.get('queue_channel_id'))),'Invalid match text channel')
    require('return_voice_channel_id' not in c or snowflake(c['return_voice_channel_id']), 'Invalid return voice channel')
    require(c['pilot_only'] is False, 'RL1 requires explicit live mode')
    require(all(snowflake(c[k]) for k in ('guild_id','queue_channel_id','voice_category_id')), 'Use numeric Discord IDs as strings')
    require(type(c['queue_size']) is int and c['queue_size'] in (2, 8), 'Queue size must be 8, or 2 for a diagnostic')
    require(isinstance(c['operator_ids'], list) and 0 < len(c['operator_ids']) <= 10
            and all(snowflake(x) for x in c['operator_ids']), 'Configure operator Discord IDs')
    if automatic:
        require(c['queue_size']==8 and c.get('max_active_matches')==2,
                'RL1 requires eight players and two server slots')
    else:
        require(False, 'Live queue requires automatic launcher accounts')
        accounts = c['test_accounts']
        require(isinstance(accounts, dict) and 2 <= len(accounts) <= 32, 'Configure 2 to 32 pilot accounts')
        require(all(snowflake(d) and valid_player_id(p) for d,p in accounts.items()), 'Invalid tester account mapping')
        require(len(set(accounts.values())) == len(accounts), 'Game accounts must be distinct')
    return json.loads(canonical(c))


class Journal:
    def __init__(self, queue, config):
        self.q = queue
        self.q.db.executescript('''
          CREATE TABLE IF NOT EXISTS pilot_config(id INTEGER PRIMARY KEY, digest TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS discord_objects(
            key TEXT PRIMARY KEY, kind TEXT NOT NULL, object_id TEXT, channel_id TEXT,
            state TEXT NOT NULL, content_hash TEXT, error TEXT);
        ''')
        digest = hashlib.sha256(canonical(config).encode()).hexdigest()
        with self.q.transaction():
            old = self.q.db.execute('SELECT digest FROM pilot_config WHERE id=1').fetchone()
            require(old is None or old[0] == digest, 'Pilot configuration changed: use a new state folder after ending the old test')
            self.q.db.execute('INSERT OR IGNORE INTO pilot_config VALUES(1,?)', (digest,))

    def get(self, key):
        row = self.q.db.execute('SELECT * FROM discord_objects WHERE key=?', (key,)).fetchone()
        return dict(row) if row else None

    def begin_create(self, key, kind):
        with self.q.transaction():
            require(self.get(key) is None, 'Creation already attempted; reconcile instead of duplicating')
            self.q.db.execute('INSERT INTO discord_objects(key,kind,state) VALUES(?,?,?)', (key,kind,'creating'))

    def record(self, key, state, *, object_id=None, channel_id=None, content_hash=None, error=None):
        with self.q.transaction():
            require(self.get(key) is not None, 'Missing creation intent')
            self.q.db.execute('''UPDATE discord_objects SET state=?, object_id=COALESCE(?,object_id),
              channel_id=COALESCE(?,channel_id), content_hash=COALESCE(?,content_hash), error=? WHERE key=?''',
              (state,object_id,channel_id,content_hash,error,key))

    def rows(self, prefix=''):
        return [dict(r) for r in self.q.db.execute('SELECT * FROM discord_objects ORDER BY key') if r['key'].startswith(prefix)]


class Pilot:
    def __init__(self, db_path, config, *, clock=None, account_lookup=None):
        self.account_lookup = account_lookup
        self.config = validate_config(config)
        self.automatic_accounts = self.config.get('account_source') == 'launcher_auth'
        require(not self.automatic_accounts or callable(account_lookup),'Automatic queue requires verified account lookup')
        options = {'size': config['queue_size'],'max_active_matches':config.get('max_active_matches',1)}
        if clock is not None:
            options['clock'] = clock
        self.q = Queue(db_path, **options)
        try:
            self.journal = Journal(self.q, self.config)
            self.q.db.execute('CREATE TABLE IF NOT EXISTS queue_cooldowns(actor TEXT PRIMARY KEY, next_at REAL NOT NULL)')
        except BaseException:
            # The Queue succeeded, but Pilot did not finish taking ownership.
            self.q.close()
            raise

    def resolve_account(self,actor):
        if self.account_lookup is not None:return self.account_lookup(actor)
        require(not self.automatic_accounts,'Account verification unavailable')
        return self.config['test_accounts'][actor]

    def rating_for(self,actor,player_id):
        return None

    def stored_account(self,actor):
        row=self.q.db.execute('SELECT player_id FROM accounts WHERE discord_id=?',(actor,)).fetchone()
        require(row is not None,'Missing queued account')
        return row[0]

    def command(self, custom_id, actor, origin, *, member_name=None):
        """Called only after Gateway origin and live guild membership verification.

        origin is created by our runtime, never accepted as JSON from a user.
        member_name=None means the Discord REST membership check did not pass.
        """
        require(snowflake(actor), 'Invalid Discord account')
        require(member_name is not None, 'You must be in the configured Shadowrun Discord server')
        parts = custom_id.split(':') if isinstance(custom_id,str) else []
        require(len(parts) in (2,3) and parts[0] == 'rq2', 'Unknown queue button')
        mode = {'join2v2':'2v2','join3':'4v4-bo3'}.get(parts[1],'4v4')
        require(mode=='4v4' or self.q.size==8, '2v2 is available in ranked only')
        action = 'join' if mode!='4v4' else parts[1]
        mid = parts[2] if len(parts) == 3 else None
        require((action in ('join','leave','resume','reset') and mid is None) or
                (action in ('accept','decline') and mid is not None and re.fullmatch('[0-9a-f]{32}',mid)),
                'Unknown queue action')
        if mid is None:
            obj = self.journal.get('board')
            require(origin.get('guild_id') == self.config['guild_id'], 'Use the configured server queue channel')
            require(origin.get('channel_id') == self.config['queue_channel_id'], 'Wrong queue channel')
        elif origin.get('guild_id') is None:
            obj = self.journal.get('dm:'+mid+':'+actor)
        else:
            require(origin['guild_id'] == self.config['guild_id'] and origin.get('channel_id') == self.config.get('match_channel_id',self.config['queue_channel_id']),
                    'Wrong match channel')
            obj = self.journal.get('match:'+mid)
        require(obj and obj['state'] == 'ready' and obj['object_id'] == origin.get('message_id')
                and obj['channel_id'] == origin.get('channel_id'), 'This queue message is stale or unrecognized')
        if action in ('resume','reset'):
            require(actor in self.config['operator_ids'], 'Only the configured test operator can do this')
            if action == 'reset':
                for m in self.q.state()['matches']:
                    if m['status'] in ('ready_check','start_pending'):
                        self.q.cancel_preview(m['id'])
                return 'Pilot ready check cancelled. Players can queue again; no rating penalty.'
            self.q.retry_pairing()
            return 'Queue pairing resumed. New checks require fresh acceptance.'
        require(self.automatic_accounts or actor in self.config['test_accounts'], 'This private pilot is limited to configured testers')
        if action in ('join','leave'):
            row = self.q.db.execute('SELECT next_at FROM queue_cooldowns WHERE actor=?',(actor,)).fetchone()
            require(row is None or self.q.now() >= row[0], 'Queue button cooldown: wait three seconds.')
        # Leaving/declining must remain available during an identity-reader outage.
        if action in ('join','accept'):
            player_id = self.resolve_account(actor)
            self.q.link_account(actor, player_id, member_name[:100] or 'Player', rating=self.rating_for(actor,player_id))
            if self.account_lookup is not None:
                with self.q.transaction():
                    self.q.event('launcher_account_verified',mid,{'discord_id':actor,'action':action})
        if action == 'join':
            if mode=='2v2':
                from duos_ratings import rating_for
                self.q.join(actor,mode,rating=rating_for(player_id))
            else:
                self.q.join(actor,mode)
            self.q.db.execute('INSERT OR REPLACE INTO queue_cooldowns VALUES(?,?)',(actor,self.q.now()+3))
            return f'You are in the {__import__("ranked_queues").LABELS[mode]} queue.' if self.q.size==8 else 'You are queued.'
        if action == 'leave':
            self.q.leave(actor)
            self.q.db.execute('INSERT OR REPLACE INTO queue_cooldowns VALUES(?,?)',(actor,self.q.now()+3))
            return 'You left the queue.'
        if action == 'accept':
            self.q.accept(mid,actor)
            return ('Accepted. Team voice is optional.' if self.q.size==8 else
                    'Accepted. Join the staging voice channel before the countdown ends.')
        self.q.decline(mid,actor)
        return 'Declined. The other players keep their queue priority.'

    def board(self):
        state = self.q.state()
        reserved = [p for p in state['queue'] if p['match_id'] is not None]
        waiting = [p for p in state['queue'] if p['match_id'] is None]
        title = 'Shadowrun RE — Queue Pilot' if self.q.size == 8 else 'Shadowrun RE — Two-Account Test'
        lines = ['Private queue test • No game server or rating updates.', '']
        if state['pairing_paused']:
            lines += ['Queue paused after a connection problem. An operator can resume it.', '']
        if reserved:
            lines += [f'Ready check: {len(reserved)}/{self.q.size} players reserved.', '']
        lines += [f'Waiting: {len(waiting)}/{self.q.size}']
        lines += [f'{i}. <@{p["discord_id"]}>' for i,p in enumerate(waiting[:32],1)] or ['No players waiting.']
        if reserved:
            lines += ['', 'Checking in: ' + ' '.join('<@'+p['discord_id']+'>' for p in reserved)]
        return {'title':title,'description':'\n'.join(lines), 'buttons':[
            ('Join Queue','rq2:join','success'), ('Leave Queue','rq2:leave','secondary'),
            ('Resume Test','rq2:resume','secondary'), ('Cancel Check','rq2:reset','danger')]}

    def match_model(self, mid):
        m = self.q._match(mid)
        players = [dict(r) for r in self.q.db.execute('SELECT * FROM members WHERE match_id=? ORDER BY discord_id',(mid,))]
        active = m['status'] in ('ready_check','start_pending')
        completed = m['status'] == 'preview_complete'
        if completed:
            title = 'Ready check passed'
            description = 'Everyone accepted and joined voice. Pilot complete — no game was launched.\n'
            for team,label in ((0,'RNA'),(1,'Lineage')):
                description += '\n'+label+': '+' '.join('<@'+p['discord_id']+'>' for p in players if p['team']==team)
        elif active and self.q.size==8:
            from ranked_queues import target
            title = 'Match ready'
            description=(f'Click Accept by <t:{int(m["deadline"])}:R>.' if m['status']=='ready_check'
                         else 'Everyone accepted. Preparing the match.')
            description+=f'\n**{sum(p["accepted"] for p in players)}/{target(self.q,mid)} accepted**'
            if m['channel_id']:description+='\nOptional team voice: <#'+m['channel_id']+'>'
            description+='\n\n'+'\n'.join('<@'+p['discord_id']+'> — '+('Accepted' if p['accepted'] else 'Waiting') for p in players)
        elif active:
            title = 'Match ready — check in'
            description = (f'Accept and join voice by <t:{int(m["deadline"])}:R>.\n'
                           + ('Voice: <#'+m['channel_id']+'>\n' if m['channel_id'] else 'Preparing staging voice…\n')
                           + f'Accepted {sum(p["accepted"] for p in players)}/{self.q.size} • '
                           + f'In voice {sum(p["in_voice"] for p in players)}/{self.q.size}\n\n')
            description += '\n'.join(('<@'+p['discord_id']+'> — '+('Accepted' if p['accepted'] else 'Waiting')
                                      +' · '+('In voice' if p['in_voice'] else 'Not in voice')) for p in players)
            description += '\n\nPrivate pilot only. No game server or Elo changes.'
        else:
            title = 'Ready check ended'
            description = 'This check is closed. See the queue message for your current position. No rating penalty.'
        return {'title':title,'description':description,'buttons':[
            ('Accept Match','rq2:accept:'+mid,'success'), ('Decline','rq2:decline:'+mid,'danger')] if active and (self.q.size!=8 or m['status']=='ready_check') else []}
