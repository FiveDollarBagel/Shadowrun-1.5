"""Guild-only Administrator controls, including RCQ1 waiting-queue clearing."""
import discord
from discord import app_commands
from queue_core import require, snowflake

NAMES={'resume-queue','cancel-ready-checks','clear-queue'}
REGISTERED=NAMES|{'ranked-map-list','cancel-match','ranked-leaderboard'}

def authorize(bot, interaction):
    require(interaction.guild_id == int(bot.c['guild_id']), 'Use these commands in the Shadowrun server.')
    require(isinstance(interaction.user,discord.Member) and not interaction.user.bot
            and interaction.user.guild_permissions.administrator,
            'Discord Administrator permission is required.')
    require(bot.healthy(), 'Discord is reconnecting. Try again shortly.')

def clear_waiting(pilot,actor,interaction_id):
    """Clear unassigned tickets atomically; never cancel or advance a match.

    Receipt lookup, the deletion and the audit event share the same write
    transaction. A retried interaction cannot clear players who joined later.
    Authorization is enforced by the Discord adapter before calling here.
    """
    require(snowflake(actor) and snowflake(interaction_id),'Invalid administrator interaction')
    q=pilot.q
    with q.transaction():
        q.db.execute('CREATE TABLE IF NOT EXISTS rl1a_admin_receipts(id TEXT PRIMARY KEY,action TEXT NOT NULL,actor TEXT NOT NULL,reply TEXT NOT NULL)')
        old=q.db.execute('SELECT action,actor,reply FROM rl1a_admin_receipts WHERE id=?',(interaction_id,)).fetchone()
        if old:
            require(old[0]=='clear-queue' and old[1]==actor,'Interaction receipt mismatch')
            return old[2]
        rows=q.db.execute('SELECT discord_id,ticket FROM entries WHERE match_id IS NULL ORDER BY ticket').fetchall()
        removed=q.db.execute('DELETE FROM entries WHERE match_id IS NULL').rowcount
        require(removed==len(rows),'Waiting queue changed during clearing')
        reply=(f'Cleared {removed} waiting player'+('s' if removed!=1 else '')+'. '
               if removed else 'No players were waiting in the queue. ')
        reply+='Ready checks, matches, Elo and the queue pause setting are unchanged. Players can join the queue again.'
        q.event('administrator_command',None,{'action':'clear-queue','actor':actor,
                'interaction_id':interaction_id,'removed_count':removed,
                'removed_tickets':[{'discord_id':r['discord_id'],'ticket':r['ticket']} for r in rows]})
        q.db.execute('INSERT INTO rl1a_admin_receipts VALUES(?,?,?,?)',
                     (interaction_id,'clear-queue',actor,reply))
    return reply


def execute(pilot,action,actor,interaction_id):
    require(action in NAMES,'Unknown administrator action')
    if action=='clear-queue':return clear_waiting(pilot,actor,interaction_id)
    q=pilot.q
    q.db.execute('CREATE TABLE IF NOT EXISTS rl1a_admin_receipts(id TEXT PRIMARY KEY,action TEXT NOT NULL,actor TEXT NOT NULL,reply TEXT NOT NULL)')
    old=q.db.execute('SELECT action,actor,reply FROM rl1a_admin_receipts WHERE id=?',(interaction_id,)).fetchone()
    if old:
        require(old[0]==action and old[1]==actor,'Interaction receipt mismatch')
        return old[2]
    if action=='resume-queue':q.tick()
    with q.transaction():
        if action=='resume-queue':
            q.db.execute("UPDATE meta SET value=0 WHERE key='pairing_paused'")
            q._pump()
            reply='Queue matchmaking resumed. Any new ready checks require fresh acceptance.'
        else:
            rows=q.db.execute("SELECT id FROM matches WHERE status IN ('ready_check','start_pending') ORDER BY created,id").fetchall()
            for row in rows:
                ids={r[0] for r in q.db.execute('SELECT discord_id FROM members WHERE match_id=?',(row[0],))}
                q._cancel(row[0],'administrator_cancelled_ready_check',ids)
            q._pump()
            reply=f'Cancelled {len(rows)} pending ready check(s). Affected players can queue again; no Elo penalty. Starting and running games were not stopped.'
        q.event('administrator_command',None,{'action':action,'actor':actor,'interaction_id':interaction_id})
        q.db.execute('INSERT INTO rl1a_admin_receipts VALUES(?,?,?,?)',(interaction_id,action,actor,reply))
    return reply

class MapListModal(discord.ui.Modal):
    def __init__(self,bot,mode='4v4'):
        import queue_maps,map_catalog
        super().__init__(title=f'{mode} Ranked Map List',timeout=600)
        self.bot=bot;self.mode=mode;self.revision,ids=queue_maps.current(bot.q,mode)
        self.entries=discord.ui.TextInput(label='Map | modes (one map per line)',style=discord.TextStyle.paragraph,
            default=map_catalog.formatted(ids),required=True,max_length=3000)
        self.add_item(self.entries)
    async def on_submit(self,interaction):
        await interaction.response.defer(ephemeral=True,thinking=True)
        try:
            authorize(self.bot,interaction)
            import queue_maps
            revision=queue_maps.update(self.bot.q,str(self.entries),self.revision,str(interaction.user.id),str(interaction.id),self.mode)
            self.bot.wake.set()
            reply=f'{self.mode} map list saved (revision {revision}). It applies when the next {self.mode} server starts preparing.'
        except ValueError as exc:reply=str(exc)
        await interaction.followup.send(reply,ephemeral=True)
        # Refresh immediately; a transient Discord failure is retried by the coordinator.
        try:
            _,channel,_=self.bot.channels()
            await self.bot.ensure_message('board',channel,self.bot.pilot.board())
        except (discord.HTTPException,ValueError):self.bot.wake.set()

class AdminCommandsMixin:
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.admin_tree=app_commands.CommandTree(self)
        guild=discord.Object(id=int(self.c['guild_id']))
        @self.admin_tree.command(name='ranked-leaderboard',description='View the 2v2 or 4v4 Elo ladder.',guild=guild)
        @app_commands.guild_only()
        @app_commands.choices(format=[app_commands.Choice(name='2v2',value='2v2'),app_commands.Choice(name='4v4',value='4v4')])
        async def ladder(interaction:discord.Interaction,format:str,page:int=1):
            from ranked_standings import standings
            try:reply=standings(self.q,format,page)
            except (ValueError,OSError) as exc:reply=str(exc)
            await interaction.response.send_message(reply,ephemeral=True,allowed_mentions=discord.AllowedMentions.none())
        @self.admin_tree.command(name='resume-queue',description='Resume ranked matchmaking after a queue pause.',guild=guild)
        @app_commands.guild_only()
        @app_commands.default_permissions(administrator=True)
        async def resume(interaction:discord.Interaction):
            await self.admin_action(interaction,'resume-queue')
        @self.admin_tree.command(name='cancel-ready-checks',description='Cancel all unstarted ready checks; players must queue again.',guild=guild)
        @app_commands.guild_only()
        @app_commands.default_permissions(administrator=True)
        async def cancel(interaction:discord.Interaction):
            await self.admin_action(interaction,'cancel-ready-checks')
        @self.admin_tree.command(name='clear-queue',description='Remove all waiting players from the queue; keep ready checks and matches.',guild=guild)
        @app_commands.guild_only()
        @app_commands.default_permissions(administrator=True)
        async def clear(interaction:discord.Interaction):
            await self.admin_action(interaction,'clear-queue')
        @self.admin_tree.command(name='ranked-map-list',description='Edit the map rotation for 2v2 or 4v4.',guild=guild)
        @app_commands.guild_only()
        @app_commands.default_permissions(administrator=True)
        @app_commands.choices(format=[app_commands.Choice(name='2v2',value='2v2'),app_commands.Choice(name='4v4',value='4v4')])
        @app_commands.describe(format='Ranked queue to edit (defaults to 4v4)',available='Show all supported map and mode combinations')
        async def maps(interaction:discord.Interaction,available:bool=False,format:str='4v4'):
            try:authorize(self,interaction)
            except ValueError as exc:
                await interaction.response.send_message(str(exc),ephemeral=True);return
            if available:
                import map_catalog
                await interaction.response.send_message('Supported map/mode combinations:\n'+map_catalog.formatted(list(range(21))),ephemeral=True);return
            await interaction.response.send_modal(MapListModal(self,format))
        @self.admin_tree.command(name='cancel-match',description='Cancel one ranked match without Elo and release its players after shutdown.',guild=guild)
        @app_commands.guild_only()
        @app_commands.default_permissions(administrator=True)
        async def cancel_match(interaction:discord.Interaction,match:int,reason:str,confirm:bool=False):
            await interaction.response.defer(ephemeral=True,thinking=True)
            try:
                authorize(self,interaction)
                import cancel_match as cm
                mid=cm.find(self.q,match)
                if not confirm:
                    reply=f'Cancel Match #{match:04d}? This stops its server, awards no Elo, and resumes pairing after cleanup. Run /cancel-match with this same match number, a reason, and confirm:True to proceed. Already-awarded matches cannot be cancelled.'
                else:
                    _,reply=cm.request(self.pilot,match,str(interaction.user.id),str(interaction.id),reason)
                    self.wake.set()
            except ValueError as exc:reply=str(exc)
            except Exception:
                reply='Cancellation status could not be confirmed. Check the match post before trying again.'
                print('RCM1 administrator cancellation needs inspection.',flush=True)
            await interaction.followup.send(reply,ephemeral=True,allowed_mentions=discord.AllowedMentions.none())
    async def setup_hook(self):
        guild=discord.Object(id=int(self.c['guild_id']))
        existing=await self.admin_tree.fetch_commands(guild=guild)
        # Never remove unrelated commands via a bulk sync.
        require(all(c.name in REGISTERED and c.type==discord.AppCommandType.chat_input for c in existing),
                'Unexpected existing guild commands; inspect before syncing RL1a')
        await self.admin_tree.sync(guild=guild)
        print('RCQ1 admin commands registered: /clear-queue, /cancel-match, /resume-queue, /cancel-ready-checks and /ranked-map-list.',flush=True)
        await super().setup_hook()
    async def admin_action(self,interaction,action):
        await interaction.response.defer(ephemeral=True,thinking=True)
        try:
            authorize(self,interaction)
            reply=execute(self.pilot,action,str(interaction.user.id),str(interaction.id))
            self.wake.set()
        except ValueError as exc:reply=str(exc)
        except Exception:
            print('RL1a administrator action failed; inspect the ranked report.',flush=True)
            reply='The action could not be confirmed. Check ranked status before trying again.'
        await interaction.followup.send(reply,ephemeral=True)
