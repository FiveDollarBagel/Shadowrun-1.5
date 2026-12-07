"""Separate rankings for each Discord format."""
from pathlib import Path
import discord
from queue_core import require

def standings(q,mode,page,bus=Path('/var/lib/shadowrun-ranked-live')):
    from live_awards import read_ratings
    from duos_ratings import read_ratings as read_duos
    require(mode in ('2v2','4v4'),'Choose 2v2 or 4v4.')
    values=(read_duos if mode=='2v2' else read_ratings)(bus)
    names=dict(q.db.execute('SELECT player_id,name FROM accounts'))
    def label(uid):
        name=names.get(uid) or ('Player …'+uid[-5:])
        return discord.utils.escape_markdown(' '.join(name.split())[:42])
    rows=sorted(values.items(),key=lambda item:(-item[1],label(item[0]).casefold(),item[0]))
    pages=max(1,(len(rows)+14)//15)
    require(1<=page<=pages,f'Choose a page from 1 to {pages}.')
    lines=[f'**{mode} ranked leaderboard** · Page {page}/{pages}']
    previous=None
    for index,(uid,rating) in enumerate(rows,1):
        if rating!=previous:rank=index
        previous=rating
        if (page-1)*15<index<=page*15:lines.append(f'{rank}. {label(uid)} — {rating:.1f}')
    return chr(10).join(lines if rows else lines+['No rated players yet.'])
