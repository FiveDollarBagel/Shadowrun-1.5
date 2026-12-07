"""Read-only checks scoped to one private match and its assigned ports."""
from pathlib import Path
import socket
import subprocess
from queue_core import require

PATTERNS=('shadowrun-ri3-*.service','shadowrun-rq3-controller-*.service',
          'shadowrun-rq4a-probe-*.service')
CGROUPS=Path('/sys/fs/cgroup/system.slice')


def assert_slot_free(slot,mid=None):
    from slot_config import checked
    checked(slot,slot["run_id"])
    require(mid is None or mid==slot["run_id"],"Slot/run mismatch")
    patterns=("shadowrun-ri3-"+mid+".service","shadowrun-rq3-controller-"+mid+".service") if mid else ()
    if not patterns:
        return ports_free(slot)
    r=subprocess.run(['systemctl','list-units','--all','--type=service','--no-legend','--plain',
                      *patterns],capture_output=True,text=True,timeout=15)
    require(r.returncode==0,'Cannot establish private server state')
    for line in r.stdout.splitlines():
        cols=line.split()
        require(len(cols)>=4 and cols[2] in ('inactive','failed'),
                'A private game, controller or probe is still active')
    # A collected systemd unit is not proof that every task disappeared.
    for pattern in patterns:
        for group in CGROUPS.glob(pattern):
            for p in [group/'cgroup.procs']+list(group.glob('**/cgroup.procs')):
                try:require(not p.read_text().strip(),'Private server tasks still exist')
                except FileNotFoundError:pass
    ports_free(slot)


def ports_free(slot):
    sockets=[]
    try:
        for port in (slot["game_port"],slot["secondary_port"]):
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sockets.append(s)
            # No reuse flags: any existing listener must block the next game.
            s.bind(('0.0.0.0',port))
    finally:
        for s in sockets:s.close()
