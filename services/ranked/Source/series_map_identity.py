"""Map identities used for ranked rotation and for verifying the mission played."""
import re

import map_catalog


_VARIANTS = {'lobby': 'Lobby', 'poco': 'Poco', 'nervecenter': 'Nerve Center'}
_ATTRITION_MISSIONS = {'small_elimination', 'small_elimination_mission',
                       'elimination', 'elimination_mission'}


def rotation_key(name):
    key = map_catalog.normalized(name)
    base = key.removesuffix('small')
    return base if base in _VARIANTS else key


def matches_selection(selected, path, label, mode, fallback=None):
    if mode != selected['mode'] or not isinstance(path, str) or not path:
        return False
    parts = path.replace('\\', '/').lower().split(':')
    folder = parts[0].strip('/').split('/')[0]
    base = _VARIANTS.get(map_catalog.normalized(folder))
    # Retail uses the same parent world for the standard and small missions.
    # Require matching world references before using the mission as evidence.
    if base and len(parts) == 3:
        world = f'{folder}/{folder}'
        prefix, sep, mission = parts[2].rpartition('/')
        if parts[:2] != [world, world] or not sep or prefix != folder:
            return False
        if mission in _ATTRITION_MISSIONS:
            if mode != 'Attrition':
                return False
            actual = base + (' (Small)' if mission.startswith('small_') else '')
            if label and map_catalog.normalized(label) not in {
                    map_catalog.normalized(base), map_catalog.normalized(actual)}:
                return False
            return map_catalog.normalized(selected['map']) == map_catalog.normalized(actual)
        if mode == 'Attrition' or re.search(r'(^|_)small(_|$)', mission):
            return False
    if not label:
        if fallback:
            label = fallback(path)
        else:
            label = {'mausoleumsmall': 'Maelstrom', 'zigdig': 'Dig Site'}.get(folder, folder)
    return map_catalog.normalized(label) == map_catalog.normalized(selected['map'])
