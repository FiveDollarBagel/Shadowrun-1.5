"""Read-only Discord launch check. No posts, channels, moves or queue mutations."""
import asyncio,json,sys
import discord
from discord_bot import QueueBot
from queue_core import require

class Probe(discord.Client):
    channels=QueueBot.channels
    match_channel=QueueBot.match_channel
    def __init__(self,config):
        intents=discord.Intents.none();intents.guilds=True;intents.voice_states=True
        super().__init__(intents=intents);self.c=config;self.passed=False
    async def on_ready(self):
        try:
            guild,text,category=self.channels();self.match_channel(guild,text)
            lobby=guild.get_channel(int(self.c['return_voice_channel_id']))
            require(isinstance(lobby,discord.VoiceChannel) and lobby.category_id==category.id,'Permanent ranked lobby must be in the configured voice category')
            for channel in (category,lobby):
                p=channel.permissions_for(guild.me)
                require(p.view_channel and p.connect and p.move_members,'Bot needs View Channel, Connect and Move Members in the category and permanent lobby')
            for did in self.c['operator_ids']:
                member=await guild.fetch_member(int(did));require(not member.bot,'Operator must be a person')
            self.passed=True
            print('PASS bot can access the live server, channels and operators; voice permissions verified',flush=True)
        except (ValueError,discord.HTTPException) as exc:
            print('Discord preflight failed: '+(str(exc) if isinstance(exc,ValueError) else type(exc).__name__),flush=True)
        finally:await self.close()

async def main():
    c=json.load(open(sys.argv[1]));token=sys.stdin.read().strip();require(bool(token),'Missing stored bot token')
    bot=Probe(c)
    try:await asyncio.wait_for(bot.start(token),timeout=45)
    finally:
        if not bot.is_closed():await bot.close()
    require(bot.passed,'Invite the existing queue bot to the live server and grant the listed channel permissions')

if __name__=='__main__':
    try:asyncio.run(main())
    except Exception as exc:
        print(str(exc) if isinstance(exc,ValueError) else type(exc).__name__);sys.exit(1)
