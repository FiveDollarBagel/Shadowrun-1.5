"""RS1: read-only native scoreboard source, no calls into the running game.

Offsets are srPlayer-relative unless marked row (native 0x150 UI payload).
Names describe scoreboard labels, not a validated performance/rating metric.
"""
import math
import struct
from observer import InvalidSample, u32

PLAYER_TYPES = {0xB4A614: 'srPlayer', 0xB4B874: 'humanPlayer', 0xB5E274: 'botPlayer'}
TEAM_VTABLE = 0xB21B34
TOTAL_OFFSETS = tuple(x for x in range(0x484, 0x4EC, 4) if x != 0x4CC)
EARNING_OFFSETS = (TOTAL_OFFSETS, (0x484,), (0x488,), (0x4A4,), (0x4A0,),
                   (0x4AC, 0x4A8), (0x4D0,), (0x4DC,), (0x4E0,),
                   (0x4C4, 0x4BC), (0x4C0, 0x4B8), (0x4D4, 0x4C8),
                   (0x4B4,), (0x4B0,), (0x4E8,), (0x498,))
RAW_OFFSETS = sorted(set(TOTAL_OFFSETS) | {0x460, 0x468, 0x46C, 0x470, 0x478, 0x47C,
    0x4F8, 0x500, 0x504, 0x508, 0x50C, 0x510, 0x514, 0x518, 0x51C, 0x520,
    0x524, 0x528, 0x52C, 0x530, 0x534, 0x53C, 0x540, 0x544})


def i32(n):
    return (n + 0x80000000) % 0x100000000 - 0x80000000


def f32(n):
    return struct.unpack('<f', struct.pack('<f', n))[0]


def row_values(raw):
    """Reproduce 0x77BFB0 and arithmetic in 0x75FFF7..0x76019F."""
    def n(offset):
        return i32(raw[f'{offset:03x}'])
    def add(*offsets):
        return i32(sum(n(o) for o in offsets))
    row = {0xB4 + i * 4: add(*offsets) for i, offsets in enumerate(EARNING_OFFSETS)}
    for src, dst in ((0x4F8,0x140), (0x460,0xF4), (0x470,0xF8), (0x468,0x100),
                     (0x478,0x108), (0x47C,0x10C), (0x504,0x114), (0x510,0x11C),
                     (0x514,0x120), (0x53C,0x138), (0x540,0x13C)):
        row[dst] = n(src)
    damage = struct.unpack('<f', struct.pack('<I', raw['46c']))[0]
    if not math.isfinite(damage):
        raise InvalidSample('nonfinite_scoreboard_damage')
    row[0xFC] = damage
    row[0x104] = (math.trunc(100.0 * f32(n(0x47C)) / f32(n(0x478))) if n(0x478) > 0 else 0)
    if not -0x80000000 <= row[0x104] <= 0x7FFFFFFF:
        row[0x104] = -0x80000000  # CVTTSD2SI indefinite integer
    for src, dst in ((0x500,0x110), (0x518,0x124), (0x544,0x144)):
        row[dst] = f32(n(src))
    row[0x118] = f32(f32(n(0x508)) + f32(n(0x50C)) / 100.0)
    row[0x12C] = add(0x528,0x520)
    row[0x128] = add(0x524,0x51C)
    row[0x130] = add(0x530,0x52C)
    row[0x134] = f32(f32(n(0x534)) / 100.0)
    return row


def tabs(row, rounds):
    """Numeric scoreboard columns; percentages retain native display scaling.

    0x4429A0 dispatches 0 summary,1 combat,2 team,3 artifact,4 FF,
    5 round end,6 accuracy. No undocumented rescaling/normalization.
    """
    r = row
    def add(*offsets):
        return i32(sum(r[x] for x in offsets))
    common = {
        'stat_summary': {'bonus_total': r[0xB4], 'kills': r[0xF4], 'deaths': r[0x100],
                         'resurrects': r[0x138], 'friendly_fire_total': add(0xD0,0xD4)},
        'combat': {'combat_total': add(0xF0,0xB8,0xBC), 'kills': r[0xF4],
                   'damage_percent': r[0xFC], 'body_clear_percent': r[0x144]},
        'team_play': {'team_play_total': add(0xE4,0xE8,0xEC), 'healing_percent': r[0x134],
                      'resurrects': r[0x138], 'res_extra_money': r[0xEC]},
        'artifact': {'artifact_total': add(0xC4,0xC8,0xCC), 'pickups': r[0x114],
                     'carry_percent': f32(r[0x118]/100.0), 'scores': r[0x11C]},
        'friendly_fire': {'friendly_fire_total': add(0xD0,0xD4), 'penalties': r[0x120],
                          'damage_percent': r[0x124]},
        'round_end': {'round_end_total': add(0xD8,0xDC), 'major_wins': r[0x12C],
                      'minor_wins': r[0x128], 'rounds': i32(rounds), 'upkeep_money': r[0x140]},
        'accuracy': {'hit_percent': r[0x104], 'shots_fired': r[0x108], 'shots_hit': r[0x10C]},
    }
    money = {
        'combat': [add(0xF0,0xB8,0xBC), r[0xB8], r[0xBC], r[0xF0]],
        'team_play': [add(0xE4,0xE8,0xEC), r[0xE4], add(0xE8,0xEC), r[0xEC]],
        'artifact': [add(0xC4,0xC8,0xCC), r[0xC4], r[0xC8], r[0xCC]],
        'friendly_fire': [add(0xD0,0xD4), r[0xD0], r[0xD4]],
        'round_end': [add(0xD8,0xDC), r[0xD8], r[0xDC], i32(rounds), r[0x140]],
    }
    return {'stats_view': common, 'money_view_columns_in_ui_order': money}


def collect(reader, game, roster):
    """Bounded, generation-checked team/player traversal, no native calls."""
    base = reader.base
    read, word = reader.read, reader.word
    checks = []
    def checked(address, count):
        value = read(address, count)
        checks.append((address, value))
        return value
    def resolve(handle, what):
        entry = base + 0xDE8CF0 + (handle & 0xFFFF) * 8
        slot = checked(entry, 8)
        if u32(slot,4) != handle or not u32(slot):
            raise InvalidSample('stale_' + what + '_handle')
        return u32(slot)
    count, pointer = u32(game,0x48), u32(game,0x44)
    if count > 16:
        raise InvalidSample('scoreboard_team_limit')
    handles = checked(pointer,count*4) if count else b''
    rows, excluded, seen_entities, seen_nodes = [], [], set(), set()
    by_id = {}
    for p in roster:
        by_id.setdefault(p['player_id_hex'], []).append(p)
    for team_index in range(count):
        team = resolve(u32(handles,team_index*4), 'scoreboard_team')
        header = checked(team,0x30)
        if u32(header) != base + TEAM_VTABLE:
            raise InvalidSample('unknown_scoreboard_team_type')
        sentinel = u32(header,0x20)
        head = checked(sentinel,4)
        node = u32(head)
        while node != sentinel:
            if node in seen_nodes or len(seen_nodes) >= 16:
                raise InvalidSample('scoreboard_player_list_cycle_or_limit')
            seen_nodes.add(node)
            link = checked(node,12)
            handle = u32(link,8)
            entity = resolve(handle,'scoreboard_player')
            if entity in seen_entities:
                raise InvalidSample('duplicate_scoreboard_entity')
            seen_entities.add(entity)
            vtable = u32(checked(entity,4)) - base
            native_type = PLAYER_TYPES.get(vtable)
            if native_type is None:
                raise InvalidSample('unknown_scoreboard_player_type')
            ids = checked(entity+0xA8,8)
            flags = checked(entity+0x21A,1)
            player_id = f'{struct.unpack("<Q",ids)[0]:016x}'
            # Match the native producer's exclusion byte; never synthesize zeros.
            if flags[0]:
                excluded.append({'entity_handle_hex':f'{handle:08x}', 'reason':'native_21a_flag',
                                 'native_type':native_type, 'team_index':team_index})
            else:
                data = read(entity+0x460,0xE8)
                raw = {f'{off:03x}':u32(data,off-0x460) for off in RAW_OFFSETS}
                payload = row_values(raw)
                matches = by_id.get(player_id,[])
                bot = native_type == 'botPlayer'
                relation = ('bot_not_account' if bot else 'zero_id' if player_id == '0'*16 else
                            'absent_from_roster' if not matches else
                            'ambiguous_roster_id' if len(matches)!=1 else
                            'team_mismatch' if matches[0]['team_raw']!=team_index else 'matched')
                rows.append({'player_id_hex':player_id, 'entity_handle_hex':f'{handle:08x}',
                    'native_type':native_type, 'bot':bot, 'team_index':team_index,
                    'team_id_raw':u32(header,0x2C), 'roster_match':relation,
                    'name':matches[0]['name'] if len(matches)==1 and not bot else None,
                    'source_words_u32':raw,
                    'native_row_values':{f'{off:03x}':v for off,v in sorted(payload.items())},
                    'scoreboard_values':tabs(payload,u32(game,0xC8))})
            node = u32(link)
    for address, original in checks:
        if read(address,len(original)) != original:
            raise InvalidSample('scoreboard_links_or_identity_changed')
    human_ids = [p['player_id_hex'] for p in rows if not p['bot']]
    duplicates = sorted({p for p in human_ids if human_ids.count(p)>1})
    for row in rows:
        if not row['bot'] and row['player_id_hex'] in duplicates:
            row['roster_match'] = 'duplicate_native_player_id'
    matched = {p['player_id_hex'] for p in rows if p['roster_match']=='matched'}
    return {'schema':'shadowrun.rs1.scoreboard.v1', 'live_validated':False,
        'native_gate_38c_raw':game[0x38C], 'native_gate_38d_raw':game[0x38D],
        'native_producer_enabled':bool(game[0x38C] or game[0x38D]),
        'players':sorted(rows,key=lambda p:(p['team_index'],p['entity_handle_hex'])),
        'excluded':excluded, 'roster_ids_without_matching_stats':sorted(set(by_id)-matched),
        'duplicate_native_player_ids':duplicates}
