"""RQ3: Discord ready check -> one RD2 diagnostic server -> delivered result."""
import argparse
import asyncio
from getpass import getpass
import os
from pathlib import Path
import sys
import tarfile
import time

import discord
from discord_bot import QueueBot, InstanceLock
from live_bridge import LivePilot
from pilot import read_config
from queue_core import require
from ssh_bridge import Transport


class LiveBot(QueueBot):
    def __init__(self,pilot,transport):
        super().__init__(pilot)
        self.transport=transport
        self.launch_task=None
        self.launch_tasks=set()
        self.next_poll=0

    async def ready_handoff(self,mid):
        # No await between the last current voice snapshot, atomic claim, and
        # scheduling transport. An interrupted claimed run is RECOVERED only.
        assignment=self.pilot.claim(mid)
        self.launch_task=asyncio.create_task(self.launch_once(mid,assignment))
        self.launch_tasks.add(self.launch_task)
        self.launch_task.add_done_callback(self.launch_tasks.discard)

    async def launch_once(self,mid,assignment):
        try:
            await self.transport.launch(assignment)
        except asyncio.CancelledError:
            self.pilot.progress(mid,'recovering','Bot stopped during handoff. Checking the same run on restart.')
            raise
        except Exception:
            self.pilot.progress(mid,'recovering','SSH handoff was not confirmed. Checking this run; no second launch will be attempted.')
            print('RQ3 handoff needs recovery. Keep this folder and State. Do not launch another test.',flush=True)

    async def poll_run(self,mid):
        assignment=self.pilot.assignment(mid)
        try:
            status=await self.transport.status(assignment)
            phase=status['phase']
            if phase=='finished':
                path=await self.transport.download(mid)
                try:
                    self.pilot.finish(mid,path)
                except (ValueError,OSError,KeyError,TypeError,tarfile.TarError):
                    self.pilot.progress(mid,'review','Server report downloaded, but completion needs inspection. Run 4-GET-REPORT.cmd and send the ZIP.')
                else:
                    print('RQ3 complete: result acknowledged, test game stopped, public server unchanged. Run 4-GET-REPORT.cmd.',flush=True)
            elif phase=='ready':
                self.pilot.progress(mid,'ready','Join RI3 Private Test in the game server browser. Play one COMPLETE match.')
            elif phase=='preparing':
                self.pilot.progress(mid,'preparing','Copying/verifying the temporary game and starting it. This can take several minutes.')
            else:
                self.pilot.progress(mid,'review','Remote controller needs inspection. Keep this State folder and collect the report.')
        except asyncio.CancelledError:
            raise
        except Exception:
            self.pilot.progress(mid,'recovering','Cannot confirm server status over SSH. Retrying status only; the existing match may still be running.')

    async def cycle(self):
        if not self.launch_tasks:
            if time.monotonic()>=self.next_poll:
                rows=list(self.q.db.execute("SELECT match_id FROM live_runs WHERE phase NOT IN ('completed','review')"))
                for row in rows:await self.poll_run(row[0])
                self.next_poll=time.monotonic()+15
        await super().cycle()

    async def close(self):
        # Stopping the Discord client does not pretend that the detached game
        # stopped. The same State folder reconnects to the same run on restart.
        tasks=list(self.launch_tasks)
        for task in tasks:task.cancel()
        if tasks:await asyncio.gather(*tasks,return_exceptions=True)
        await super().close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,type=Path)
    parser.add_argument('--state',required=True,type=Path)
    args=parser.parse_args()
    root=Path(__file__).resolve().parents[1]
    require(args.state.resolve()==root/'State','Use this package State folder')
    args.state.mkdir(parents=True,exist_ok=True)
    lock=InstanceLock(args.state/'bot.lock')
    pilot=None
    try:
        config=read_config(args.config)
        pilot=LivePilot(args.state/'queue.sqlite3',config)
        transport=Transport(root)
        # Check the desktop key before inviting anyone to accept a game.
        if sys.platform=='win32':asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
        asyncio.run(transport.preflight())
        print('RQ3 SSH check passed. After BOTH accept + join voice, ONE private server will start.',flush=True)
        token=os.environ.get('SHADOWRUN_QUEUE_BOT_TOKEN') or getpass('Discord BOT token (hidden; not saved): ')
        require(bool(token.strip()),'Bot token is required')
        LiveBot(pilot,transport).run(token.strip(),log_handler=None)
    finally:
        if pilot is not None:pilot.q.close()
        lock.close()


if __name__=='__main__':
    try:main()
    except discord.LoginFailure:
        print('RQ3 stopped: Discord rejected the bot token. No token saved.');sys.exit(1)
    except (ValueError,RuntimeError,OSError) as e:
        print('RQ3 stopped: '+str(e));sys.exit(1)
