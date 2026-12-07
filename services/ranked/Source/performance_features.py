"""Preserve Operator's preferred secondary Elo inputs. No formula or rank writes.

This accepts a native scoreboard row for offline inspection; it neither
authenticates the result nor makes it eligible for ranked submission.
"""
import json
import math
from pathlib import Path


def policy():
    return json.loads(Path(__file__).with_name('performance_policy.json').read_text(encoding='utf-8'))


def extract(row):
    if not isinstance(row, dict) or row.get('bot') is not False or row.get('roster_match') != 'matched':
        raise ValueError('A matched human scoreboard row is required')
    view = row.get('scoreboard_values', {}).get('stats_view')
    if not isinstance(view, dict):
        raise ValueError('Missing native stats view')
    p = policy()
    fields = p['secondary_priority_fields'] + p['secondary_support_candidates'] + p['context_fields']
    values, missing = {}, []
    for path in fields:
        tab, key = path.split('.')
        value = view.get(tab, {}).get(key)
        if value is None:
            missing.append(path)
            continue
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError('Invalid native value for ' + path)
        values[path] = value
    return {'schema': 'shadowrun.rq1.performance-features.v1',
            'player_id_hex': row.get('player_id_hex'), 'team_index': row.get('team_index'),
            'rank_updates': False, 'rating_ready': False, 'rating_adjustment': None,
            'values_native_units': values, 'missing_fields': missing,
            'excluded_fields': p['excluded_until_validated'],
            'requires_independently_verified_final_result': True}
