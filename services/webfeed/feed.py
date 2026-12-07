"""Build a public view from committed ranked receipts. Runtime dependency: Python 3."""
import datetime as dt
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import tempfile
from contextlib import closing

SCHEMA = "shadowrun.ranked.public.v1"
LEDGER = Path("/var/lib/shadowrun-ranked-live/private/elo.sqlite3")
QUEUE = Path("/var/lib/shadowrun-queue-live/queue.sqlite3")
AWARDS = Path("/var/lib/shadowrun-ranked-live/responses")
STATE = Path("/var/lib/shadowrun-ranked-webfeed")
MAPS = {"zigdig":"Dig Site", "nervecenter":"Nerve Center", "powerstation":"Power Station",
        "mausoleumsmall":"Maelstrom", "lobbysmall":"Lobby Small", "pinnaclesmall":"Pinnacle Small"}
COUNTERS = {
    "kills": ("stat_summary","kills"), "deaths": ("stat_summary","deaths"),
    "resurrects": ("stat_summary","resurrects"), "scoreboardBonus": ("stat_summary","bonus_total"),
    "friendlyFireTotal": ("stat_summary","friendly_fire_total"),
    "shotsFired": ("accuracy","shots_fired"), "shotsHit": ("accuracy","shots_hit"),
    "artifactPickups": ("artifact","pickups"), "artifactScores": ("artifact","scores"),
}
SIGNED = {"scoreboardBonus","friendlyFireTotal"}
# The public names below are scoreboard columns. Internal capture fields are excluded.
TABS = {
    "stat_summary": ("bonus_total","kills","deaths","resurrects","friendly_fire_total"),
    "combat": ("combat_total","kills","damage_percent","body_clear_percent"),
    "team_play": ("team_play_total","healing_percent","resurrects","res_extra_money"),
    "artifact": ("artifact_total","pickups","carry_percent","scores"),
    "friendly_fire": ("friendly_fire_total","penalties","damage_percent"),
    "round_end": ("round_end_total","major_wins","minor_wins","rounds","upkeep_money"),
    "accuracy": ("hit_percent","shots_fired","shots_hit"),
}
MONEY_COLUMNS={"combat":4,"team_play":4,"artifact":4,"friendly_fire":3,"round_end":5}

def scoreboard(stats, money):
    if not isinstance(stats,dict):
        return None
    def clean(n):
        return n if type(n) in (int,float) and math.isfinite(n) else None
    tabs={}
    for tab,fields in TABS.items():
        raw=stats.get(tab) or {}
        tabs[tab]={field:clean(raw.get(field)) for field in fields}
    money=money or {}
    tabs["moneyColumns"]={}
    for tab,n in MONEY_COLUMNS.items():
        row=money.get(tab)
        tabs["moneyColumns"][tab]=[clean(x) for x in row] if isinstance(row,list) and len(row)==n else None
    return tabs


def dump(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",",":")).encode()

def atomic(path, data, mode=0o600):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def ro(path):
    db = sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True, timeout=3)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("BEGIN")
    return db

def public_id(key, group, uid):
    return hmac.new(key, (group + "/" + uid).encode(), hashlib.sha256).hexdigest()[:24]

def display(value):
    if not isinstance(value,str):
        return None
    value = "".join(c for c in value if c.isprintable()).strip()
    if not value or len(value)>80 or re.fullmatch(r"(?:0x)?[0-9a-fA-F]{16,}|<@!?\d+>|\d{15,}",value):
        return None
    return value

def label_for_map(match):
    name = display(match.get("map_name"))
    if name:
        return name
    raw = str(match.get("map_path") or "").replace(chr(92),"/").split(":")[0].strip("/")
    if not raw:
        return None
    parts = raw.split("/")
    stem = parts[-2] if len(parts)>1 and parts[0].lower() in ("level","world","map") else parts[0]
    stem = stem.split(".")[0].lower()
    return display(MAPS.get(stem,stem.replace("_"," ").title()))

