"""RQ6 read-only adapter for A2 GameAccessService's atomic GameState snapshot.

Only the root worker reads the auth file. No leases, secrets or names are
published. An existing allocation proves linkage, not current guild membership
or a running game: Discord REST membership and native admission still apply.
None scope publishes all launcher links; Discord membership is checked separately.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import stat
import subprocess
import time
from queue_core import canonical, require, snowflake, valid_player_id

SNAPSHOT = Path('/var/lib/shadowrun-ranked-live/responses/account-links.json')
SCHEMA = 'shadowrun.rq7.account-links.v1'
MAX_AGE = 30


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'Duplicate identity state field')
        result[key] = value
    return result


def read_json(path, *, owner, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == owner
                and not s.st_mode & 0o022 and s.st_size <= limit,
                'Untrusted identity state file')
        raw = f.read(limit + 1)
    require(len(raw) <= limit, 'Identity state is too large')
    return json.loads(raw, object_pairs_hook=unique_pairs)


def scope_digest(expected):
    if expected is None:return hashlib.sha256(b'shadowrun.rq7.all-launcher-accounts.v1').hexdigest()
    require(isinstance(expected, dict) and len(expected) == 2
            and all(snowflake(d) and valid_player_id(p) for d, p in expected.items())
            and len(set(expected.values())) == 2, 'Expected the two-account pilot')
    return hashlib.sha256(canonical(expected).encode()).hexdigest()


def extract_links(state, expected):
    scope_digest(expected)
    require(isinstance(state, dict) and set(state) == {'NextTag', 'Accounts', 'Leases'},
            'Unsupported auth account schema')
    nxt, accounts = state['NextTag'], state['Accounts']
    require(type(nxt) is int and 0x20000000 <= nxt < 0x60000000
            and isinstance(accounts, dict) and len(accounts) <= 100000
            and isinstance(state['Leases'], dict) and len(state['Leases']) <= 10000,
            'Invalid auth account state')
    seen, links = set(), {}
    for discord_id, account in accounts.items():
        require(snowflake(discord_id) and isinstance(account, dict)
                and set(account) == {'Tag', 'Username'}, 'Invalid auth account')
        tag = account['Tag']
        require(type(tag) is int and 0x20000000 <= tag < nxt and tag not in seen
                and isinstance(account['Username'], str), 'Invalid or duplicate game identity')
        seen.add(tag)
        if expected is None or discord_id in expected:
            player_id = f'{0x5348525500000000 | tag:016x}'
            require(expected is None or player_id == expected[discord_id], 'Verified game identity differs from pilot history')
            links[discord_id] = player_id
    return links


def auth_source():
    """Discover only the running, fixed auth service's store; never log environ."""
    require(os.geteuid() == 0, 'Auth account reader requires root')
    account = pwd.getpwnam('shadowrun-auth')
    require(account.pw_uid > 0, 'Expected unprivileged auth service')
    args = ['systemctl', 'show', 'shadowrun-auth-a1.service', '-p', 'MainPID', '--value']
    pid = subprocess.run(args, check=True, capture_output=True, text=True, timeout=10).stdout.strip()
    require(pid.isdecimal() and int(pid) > 1, 'Auth service is unavailable')
    proc = Path('/proc') / pid
    require(proc.stat().st_uid == account.pw_uid, 'Unexpected auth process owner')
    require((proc/'cmdline').read_bytes().split(b'\0')[0] == b'/opt/shadowrun-auth-a1/Shadowrun.Auth',
            'Unexpected auth process')
    raw = (proc/'environ').read_bytes()
    require(len(raw) < 1024 * 1024, 'Invalid auth environment')
    values = [x.split(b'=', 1)[1] for x in raw.split(b'\0') if x.startswith(b'AUTH_SESSION_STORE=')]
    require(len(values) == 1, 'Auth store is not configured')
    path = Path(values[0].decode('utf-8') + '.games.json')
    base = Path('/var/lib/shadowrun-auth-a1')
    require(path.is_absolute() and path.is_relative_to(base) and path.resolve(strict=True) == path,
            'Unexpected auth store location')
    # All traversed directories must be trusted and non-writable by the bot.
    for parent in path.parents:
        s = parent.stat()
        require(s.st_uid in (0, account.pw_uid) and not s.st_mode & 0o022,
                'Untrusted auth store directory')
    again = subprocess.run(args, check=True, capture_output=True, text=True, timeout=10).stdout.strip()
    require(again == pid, 'Auth restarted during identity discovery; retry shortly')
    return path, account.pw_uid


def read_authoritative(expected):
    path, owner = auth_source()
    return extract_links(read_json(path, owner=owner, limit=64*1024*1024), expected)


def valid_links(links):
    return (isinstance(links,dict) and len(links)<=100000
            and all(snowflake(d) and valid_player_id(p) for d,p in links.items())
            and len(set(links.values()))==len(links))


def make_snapshot(links, expected, now=None):
    require(valid_links(links) and (expected is None or
            set(links) <= set(expected) and all(expected[d] == p for d, p in links.items())),
            'Invalid verified links')
    return {'schema': SCHEMA, 'scope_digest': scope_digest(expected),
            'checked_at': time.time() if now is None else now, 'links': links}


def snapshot_links(expected, path=SNAPSHOT, now=None):
    """Bot reader: only root-published, scoped, fresh snapshots are accepted."""
    try:
        data = read_json(path, owner=0, limit=16*1024*1024)
        require(isinstance(data, dict) and set(data) == {'schema', 'scope_digest', 'checked_at', 'links'}
                and data['schema'] == SCHEMA and data['scope_digest'] == scope_digest(expected),
                'Invalid identity snapshot')
        stamp = data['checked_at']; now = time.time() if now is None else now
        require(type(stamp) in (int, float) and math.isfinite(stamp) and 0 <= now-stamp <= MAX_AGE,
                'Expired identity snapshot')
        links = data['links']
        require(valid_links(links) and (expected is None or set(links) <= set(expected)
                and all(expected[d] == p for d, p in links.items())), 'Invalid verified links')
        return links
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError('Account verification is temporarily unavailable. Please try again shortly.') from None


def lookup(expected, actor, path=SNAPSHOT):
    links = snapshot_links(expected, path)
    require(actor in links, 'Launch Shadowrun once through the Discord-connected launcher, then try the queue again.')
    return links[actor]
