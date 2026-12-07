"""Installer rollback only: remove RL2's new guild command, never other commands."""
import asyncio,json,sys
from pathlib import Path
import discord
from discord import app_commands
async def main():
 config=json.loads(Path('/etc/shadowrun-ranked-live/config.json').read_text())
 token=sys.stdin.read().strip()
 if not token:raise RuntimeError('Missing credential')
 client=discord.Client(intents=discord.Intents.none())
 tree=app_commands.CommandTree(client)
 async with client:
  await client.login(token)
  for command in await tree.fetch_commands(guild=discord.Object(id=int(config['guild_id']))):
   if command.name=='ranked-map-list' and command.type==discord.AppCommandType.chat_input:await command.delete()
 print('RL2 map-list command removed for rollback; other commands untouched.')
if __name__=='__main__':
 try:asyncio.run(main())
 except Exception as e:print('RL2 command rollback needs inspection: '+type(e).__name__);sys.exit(1)
