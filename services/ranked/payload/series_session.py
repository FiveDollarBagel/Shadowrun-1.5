"""One ranked server reservation, with an independent capture and receiver per map."""
import json
import os
from pathlib import Path
import time

import lifecycle
import live_delivery
import map_catalog
import map_label
import observer
import ready_capture
import single_match
from export_results import MODES
from series_map_identity import matches_selection

require = lifecycle.require


def lobby(snapshot):
    game = snapshot.get('game', {})
    return snapshot.get('network_state') == 7 and (game.get('status') == 'no_game_type' or
            (game.get('status') == 'observed' and game.get('phase_raw') == 0))


def gate_for_map(log, number):
    """A second ready check must prove its own release and final start edge."""
    require(number in (1, 2, 3) and not log['truncated'], 'Incomplete map start log')
    leg = 1
    lines = []
    for line in log['lines']:
        if line.startswith('RG4 SERIES '):
            require(leg < 3 and line == f'RG4 SERIES map={leg+1}', 'Unexpected map start marker')
            leg += 1
        elif leg == number and line.startswith('RG4 GATE '):
            lines.append(line)
    require(leg >= number and lines, 'Missing ready evidence for this map')
    return {**log, 'lines': lines, 'gate_observed': True,
            'start_committed': any('start_committed=0x00000001' in line for line in lines)}


def receiver_base(leg):
    return live_delivery.BASE if leg == 1 else live_delivery.BASE / str(leg)


class Series:
    def __init__(self, report, slot, output, root):
        settings = map_catalog.settings(slot['match_settings'])
        plan = settings['series']
        require(plan['leg'] == 1 and plan['root'] == report['run_id'], 'Expected first map of the series')
        self.report, self.output, self.root = report, Path(output), root
        self.plan = plan['maps']
        self.match = report['run_id']
        self.roster = report['assignment']
        self.receipts = []
        self.wins = [0, 0]
        self.leg = 1
        self.started = 0
        self.progress_file = self.output.parent / 'SERIES-PROGRESS.json'
        self.stage = 'ready'
        self.progress()

    def progress(self):
        value = dict(run_id=self.match, leg=self.leg, started=self.started, score=self.wins, stage=self.stage)
        tmp = self.progress_file.with_suffix('.tmp')
        tmp.write_text(json.dumps(value))
        os.replace(tmp, self.progress_file)

    def open_map(self):
        self.completion = self.delivery = None
        self.report['same_server_leg'] = self.leg
        self.capture = ready_capture.Capture(self.report['test_pid'], self.report['test_ticks'], self.root,
                                             self.report['unit'], self.output, self.match)
        self.capture.meta['assignment'] = self.roster
        self.capture.start()
        self.delivery = live_delivery.Session(self.match, self.capture.meta, base=receiver_base(self.leg))
        self.completion = single_match.Lifecycle(self.capture, self.report, self.output, self.root,
                                                  saver=self.delivery, require_delivery=True)
        if self.leg > 1:
            # Wine reads this next to the game executable, after the receiver is bound.
            require(len(self.receipts) == self.leg - 1, 'Previous map has no verified receipt')
            marker = self.root / 'game' / f'Ranked-Series-{self.leg}.ready'
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            os.close(fd)
            print(f'BO3: map {self.leg} receiver bound and lobby start requested.', flush=True)

    def hold(self, reason):
        self.stage = 'review'
        self.report['series_review_reason'] = str(reason)[:240]
        self.progress()
        print(f'BO3: map {self.leg} held for inspection: {str(reason)[:240]}', flush=True)

    def poll(self):
        if self.stage == 'review':
            return None
        try:
            return self.poll_map()
        except (ValueError, OSError, KeyError, RuntimeError) as exc:
            if self.stage != 'rotating' and self.leg == 1 and self.completion.terminal_at is None:
                raise
            self.hold(f'{type(exc).__name__}: {exc}')
            return None

    def poll_map(self):
        self.capture.poll()
        if self.capture.play_announced and self.started < self.leg:
            game = (self.capture.previous or {}).get('game',{})
            if game.get('status') == 'observed' and game.get('phase_raw') == 3:
                path = game.get('map_path')
                try:
                    current_path,label = map_label.read_map_name(self.capture.mem,self.capture.base)
                    if current_path != path:
                        label = None
                except (ValueError,OSError,UnicodeError,observer.InvalidSample):
                    label = None
                if matches_selection(map_catalog.item(self.plan[self.leg-1]),path,label,MODES.get(game.get('mode'))):
                    self.capture.meta.setdefault('map_labels', {})[path] = map_catalog.item(self.plan[self.leg-1])['map']
                    self.started = self.leg
                    self.stage = 'playing'
                    self.progress()
        finished = self.completion.poll()
        if self.completion.summary.get('stop_for_review'):
            self.hold(self.completion.summary.get('review_stop_reason', 'Map result needs inspection'))
            return None
        if not finished:
            return None
        if len(self.receipts) < self.leg:
            receipt = self.completion.receipt['delivery_receipt']
            export = json.loads((self.completion.candidate/'match-observations.json').read_bytes())
            require(len(export['matches']) == 1, 'Expected one game in this map capture')
            game = export['matches'][0]
            label = self.capture.meta.get('map_labels',{}).get(game['map_path'])
            selected = map_catalog.item(self.plan[self.leg-1])
            require(matches_selection(selected, game['map_path'], label, game['mode_display']),
                    f"Map {self.leg} expected {selected['map']} / {selected['mode']}, "
                    f"observed {game['map_path']} / {game['mode_display']} (label {label!r})")
            require(receipt['native_game_id'] == game['native_game_id'] and
                    all(r['native_game_id'] != receipt['native_game_id'] for r in self.receipts),
                    'Native map result duplicated or changed')
            score = receipt['terminal_score']
            require(score == game['terminal_score'] and score[0] != score[1], 'Ambiguous map score')
            self.wins[int(score[1] > score[0])] += 1
            self.started = self.leg
            self.receipts.append(receipt)
            self.report['same_server_receipts'] = self.receipts.copy()
            self.stage = 'finished' if max(self.wins) == 2 else 'rotating'
            self.progress()
        if max(self.wins) == 2:
            return 'single-match-delivered-grace-complete'
        require(self.leg < 3, 'Undecided three-map series')
        if not lobby(self.capture.previous or {}):
            if time.monotonic() - self.completion.terminal_at >= 180:
                self.hold('Next lobby not observed within three minutes of the final score')
            return None
        archive = self.output / ('map-' + str(self.leg))
        archive.mkdir(mode=0o700)
        self.delivery.close(archive)
        self.delivery = None
        self.capture.finish('verified-series-map')
        self.capture = None
        for path in [self.output/'ready-observations.jsonl', self.output/'READY-SUMMARY.json',
                     *sorted(self.output.glob('final-result-*'))]:
            path.rename(archive/path.name)
        self.leg += 1
        self.stage = 'ready'
        self.open_map()
        self.progress()
        return None
