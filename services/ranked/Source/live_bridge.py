"""RQ3 diagnostic handoff. Local trusted controller records, never rating writes."""
import hashlib
import gzip
import json
from pathlib import Path
import re
import tarfile
import zlib

from live_formula import TEAM_SIZES
from pilot import Pilot
from queue_core import canonical, require, valid_player_id


REPORT_EXPANDED_LIMIT = 512 * 1024 * 1024
PROOF_MEMBERS = frozenset((
    'RD2-REPORT.json', 'delivery/DELIVERY-RECEIPT.json', 'RL2C-RECOVERY.json',
    'RDE1-RECOVERY.json', 'RDE2-RECOVERY.json', 'RDE4-RECOVERY.json',
    'RDE5-RECOVERY.json', 'RDE6R-RECOVERY.json',
))


class _BoundedReport:
    def __init__(self, expanded):
        self.expanded = expanded
        self.remaining = REPORT_EXPANDED_LIMIT

    def read(self, size):
        data = self.expanded.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        require(self.remaining >= 0, 'Expanded server report too large')
        return data


def _report_documents(path):
    # Archive copies of the native stream, checkpoint and outbox are useful to
    # operators. Only the selected proof documents need to be held in memory.
    found = {}
    with gzip.open(path, 'rb') as expanded:
        stream = _BoundedReport(expanded)
        with tarfile.open(fileobj=stream, mode='r|', bufsize=64 * 1024) as archive:
            for index, member in enumerate(archive):
                require(index < 1000, 'Too many report members')
                require(0 <= member.size <= REPORT_EXPANDED_LIMIT, 'Expanded server report too large')
                if member.name in PROOF_MEMBERS:
                    require(member.name not in found and member.isfile()
                            and 0 < member.size <= 2 * 1024 * 1024, 'Invalid report member')
                    value = json.load(archive.extractfile(member))
                    require(isinstance(value, dict), 'Invalid report member')
                    found[member.name] = value
        # Verify gzip integrity through EOF and charge trailing padding to the
        # same limit. tar can stop at its end marker before gzip reaches EOF.
        while stream.read(64 * 1024):
            pass
    return found


# Only fixed contract errors are suitable for the match post. Other errors can
# contain identifiers, paths or input values. Preserve their stage instead.
INSPECTION_REASONS = frozenset((
    'Missing/oversized server report', 'Expanded server report too large', 'Too many report members',
    'Invalid report member', 'Report belongs to another assignment', 'Report slot binding mismatch',
    'Unexpected rating write', 'Missing read-only shared Resources evidence', 'Server cleanup/startup needs review',
    'Match did not finish normally', 'Missing native readiness evidence',
    'Result acknowledgement missing or inconsistent', 'Bad diagnostic receipt', 'Local result binding mismatch',
    'Result receipt mismatch: evidence_digest', 'Result receipt mismatch: native_game_id',
    'Result receipt mismatch: terminal_score', 'Invalid final score', 'Series did not complete in one server',
    'Live registration missing or changed', 'Registered account binding changed',
    'Result differs from registered live roster', 'Final report and committed receiver differ',
    'Result predates live registration', 'Played map/mode differs from the assigned ranked selection',
    'Saved payload hash mismatch', 'Saved export differs from raw result replay', 'Saved receiver receipt mismatch',
    'Native identity mismatch', 'Ambiguous match count', 'Wrong exported observation', 'Outcome mismatch',
    'Incomplete or bot-containing match', 'Unsupported verified result mode', 'Incomplete roster',
    'Receiver record exceeds bounds', 'Disconnect result has unresolved validation flags',
    'Missing verified match-wide result', 'Missing verified retained final statistics', 'Wrong player/team',
    'Invalid map score', 'Duplicate native game', 'Series participants changed', 'Map participants changed',
    'Map out of sequence', 'Series still in progress', 'Series map result changed',
    'Award/report mismatch', 'Award ladder mismatch', 'Invalid award receipt', 'Award roster mismatch',
    'Compressed report exceeds 64 MiB', 'Report file is missing or invalid', 'Report data is malformed',
    'Result validation needs inspection', 'Rating validation needs inspection', 'Queue completion needs inspection',
))


def inspection_reason(error, fallback):
    if isinstance(error, (gzip.BadGzipFile, EOFError, tarfile.TarError, json.JSONDecodeError, UnicodeDecodeError)):
        return 'Report data is malformed'
    reason = str(error)
    return reason if reason in INSPECTION_REASONS else fallback


def checked_assignment(a):
    require(isinstance(a,dict) and set(a)=={'schema','run_id','owner_tag','roster','roster_sha256'}, 'Bad assignment')
    mid=a['run_id'];require(isinstance(mid,str) and re.fullmatch('[0-9a-f]{32}',mid),'Bad run ID')
    sizes = {**TEAM_SIZES, 'ranked_2v2': 2}
    r=a['roster'];require(isinstance(r,dict) and set(r)=={'schema','mode','players'}
        and r['schema']=='shadowrun.rg3.roster.v1' and r['mode'] in sizes,'Live matches require a ranked roster')
    per_team=sizes[r['mode']]
    players=r['players'];require(isinstance(players,list) and len(players)==2*per_team and all(isinstance(p,dict)
        and set(p)=={'player_id_hex','team'} and valid_player_id(p['player_id_hex'])
        and type(p['team']) is int and p['team'] in (0,1) for p in players),'Invalid live roster')
    require(len({p['player_id_hex'] for p in players})==2*per_team and sorted(p['team'] for p in players)==[0]*per_team+[1]*per_team,'Expected distinct players on two full teams')
    require(a['schema']=='shadowrun.rg3.launch-assignment.v1'
        and a['owner_tag']==f'{0x70000000|(int(mid[:8],16)&0x0fffffff):08X}'
        and a['roster_sha256']==hashlib.sha256(canonical(r).encode()).hexdigest(),'Assignment digest mismatch')
    return a


def report_verdict(path, assignment, *, shared_resources=False, expected_slot=None):
    """Read a bounded archive without extracting. Transport is authenticated SSH.

    A report is controller evidence, not a new ranked-result API. Require the
    bound assignment, delivered receipt, stopped game and unchanged public game.
    Uncertain/failing reports never release queued accounts automatically.
    """
    checked_assignment(assignment)
    path=Path(path)
    require(path.is_file() and path.stat().st_size<=64*1024*1024, 'Missing/oversized server report')
    try:
        found = _report_documents(path)
    except zlib.error as exc:
        raise ValueError('Report data is malformed') from exc
    if 'RDE6R-RECOVERY.json' in found:
        require(set(found)=={'RDE6R-RECOVERY.json'}, 'Ambiguous Match0039 recovery report')
        from match39_recovery import verdict
        return verdict(path,assignment,expected_slot)
    if 'RDE5-RECOVERY.json' in found:
        require(set(found)=={'RDE5-RECOVERY.json'}, 'Ambiguous mid-round recovery report')
        from midround_rejoin_recovery import verdict
        return verdict(path,assignment,expected_slot)
    if 'RDE4-RECOVERY.json' in found:
        require(not any(k in found for k in ('RD2-REPORT.json','RL2C-RECOVERY.json','RDE1-RECOVERY.json','RDE2-RECOVERY.json')), 'Ambiguous early-rejoin recovery report')
        from early_rejoin_recovery import verdict
        return verdict(path,assignment,expected_slot)
    if 'RDE2-RECOVERY.json' in found:
        require(not any(k in found for k in ('RD2-REPORT.json','RL2C-RECOVERY.json','RDE1-RECOVERY.json')), 'Ambiguous terminal result recovery report')
        from terminal_result import verdict
        return verdict(path,assignment,expected_slot)
    if 'RDE1-RECOVERY.json' in found:
        require('RD2-REPORT.json' not in found and 'RL2C-RECOVERY.json' not in found,'Ambiguous disconnect recovery report')
        from disconnected_result import verdict
        return verdict(path,assignment,expected_slot)
    if 'RL2C-RECOVERY.json' in found:
        require('RD2-REPORT.json' not in found,'Ambiguous normal/reviewed report')
        from reviewed_result import verdict
        return verdict(path,assignment,expected_slot)
    report=found.get('RD2-REPORT.json',{})
    receipt=found.get('delivery/DELIVERY-RECEIPT.json',{})
    require(report.get('run_id')==assignment['run_id'] and report.get('assignment')==assignment, 'Report belongs to another assignment')
    if expected_slot is not None:require(report.get('instance_slot')==expected_slot,'Report slot binding mismatch')
    require(report.get('rank_updates') is False, 'Unexpected rating write')
    if shared_resources:
        require(report.get('shared_resource_mount_verified') is True
                and report.get('resource_comparison',{}).get('shared_read_only') is True,
                'Missing read-only shared Resources evidence')
    require(all(report.get(k) is True for k in ('infrastructure_passed','public_unchanged','test_stopped','copy_removed','startup_verified','assignment_environment_verified')), 'Server cleanup/startup needs review')
    require(report.get('stop_reason')=='single-match-delivered-grace-complete', 'Match did not finish normally')
    require(report.get('results_capture',{}).get('capture_ok') is True
            and report.get('readiness_log',{}).get('gate_observed') is True
            and report.get('readiness_log',{}).get('start_committed') is True, 'Missing native readiness evidence')
    delivery=report.get('result_delivery',{})
    lifecycle=report.get('single_match_lifecycle',{})
    local=lifecycle.get('receipt',{})
    require(delivery.get('receiver_acknowledged') is True and delivery.get('receipt')==receipt
            and local.get('delivery_receipt')==receipt and local.get('receiver_acknowledged') is True
            and lifecycle.get('automatic_close_authorized') is True
            and lifecycle.get('state')=='delivered_ready_to_close', 'Result acknowledgement missing or inconsistent')
    require(receipt.get('schema')=='shadowrun.rd1.receipt.v1'
            and receipt.get('run_id')==assignment['run_id'] and receipt.get('delivery_id')==assignment['run_id']
            and receipt.get('purpose')=='diagnostic_delivery_only'
            and all(receipt.get(k) is False for k in ('rank_updates','rating_ready','backend_ranked_acknowledgement')), 'Bad diagnostic receipt')
    require(local.get('run_id')==assignment['run_id'] and local.get('local_store_reopened_verified') is True
            and local.get('assignment_digest')==hashlib.sha256(canonical(assignment).encode()).hexdigest(), 'Local result binding mismatch')
    for k in ('evidence_digest','native_game_id','terminal_score'):
        require(receipt.get(k) is not None and receipt[k]==local.get(k), 'Result receipt mismatch: '+k)
    score=receipt['terminal_score']
    require(isinstance(score,list) and len(score)==2 and all(type(x) is int and x>=0 for x in score), 'Invalid final score')
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    verdict={'terminal_score':score,'receipt':receipt,'archive_sha256':digest.hexdigest()}
    if 'same_server_leg' in report:
        receipts=report.get('same_server_receipts')
        require(isinstance(receipts,list) and len(receipts) in (2,3) and len(receipts)==report['same_server_leg']
                and receipts[-1]==receipt,'Series did not complete in one server')
        verdict.update(same_server_receipts=receipts,series_pid=report['test_pid'],series_ticks=report['test_ticks'])
    return verdict


class LivePilot(Pilot):
    connected_message='RQ3 connected. Both accept + join voice will start ONE private game. No Elo updates.'
    shared_resources_required=False
    repeat_matches=False
    state_mode="rq3-live-one-match-v1"

    def __init__(self, db_path, config, **kwargs):
        require(config['queue_size']==8, 'Live queue requires eight players')
        super().__init__(db_path,config,**kwargs)
        try:
            self.q.db.execute('''CREATE TABLE IF NOT EXISTS live_runs(
              match_id TEXT PRIMARY KEY, phase TEXT NOT NULL, detail TEXT NOT NULL,
              outcome TEXT, updated REAL NOT NULL)''')
            with self.q.transaction():
                old=self.q.db.execute('SELECT digest FROM pilot_config WHERE id=3').fetchone()
                # Do not reinterpret an old preview database as live state.
                require(old is not None or not self.q.db.execute('SELECT 1 FROM matches').fetchone(),
                        'Use a fresh RQ3 State folder; do not copy RQ2 State')
                require(old is None or old[0]==self.state_mode,'Wrong controller mode')
                self.q.db.execute("INSERT OR IGNORE INTO pilot_config VALUES(3,?)",(self.state_mode,))
                # Crash between core claim and local journal insert: recover only.
                for r in self.q.db.execute("SELECT id FROM matches WHERE status='starting'").fetchall():
                    self.q.db.execute("INSERT OR IGNORE INTO live_runs VALUES(?,'recovering','Checking existing run; never launching it again',NULL,?)",(r[0],self.q.now()))
        except BaseException:
            self.q.close()
            raise

    def launch_record(self, mid):
        row=self.q.db.execute('SELECT * FROM live_runs WHERE match_id=?',(mid,)).fetchone()
        return dict(row) if row else None

    def assignment(self,mid):
        row=self.q.db.execute('SELECT assignment,digest FROM launches WHERE match_id=?',(mid,)).fetchone()
        require(row and hashlib.sha256(row[0].encode()).hexdigest()==row[1], 'Stored assignment mismatch')
        return checked_assignment(json.loads(row[0]))

    def claim(self,mid):
        if self.repeat_matches:
            require(self.q.db.execute("SELECT COUNT(*) FROM live_runs WHERE phase NOT IN ('completed','closed_review')").fetchone()[0]<self.q.max_active_matches,'All server slots are occupied')
        else:require(not self.q.db.execute('SELECT 1 FROM live_runs').fetchone(),'One launch per legacy test')
        a=self.q.claim_launch(mid)
        checked_assignment(a)
        with self.q.transaction():
            self.q.db.execute("INSERT INTO live_runs VALUES(?,'preparing','Preparing the private server',NULL,?)",(mid,self.q.now()))
            if not self.repeat_matches:self.q.db.execute("UPDATE meta SET value=1 WHERE key='pairing_paused'")
        return a

    def progress(self,mid,phase,detail,*,completion_review=None):
        require(phase in ('preparing','ready','in_progress','match_complete','recovering','review'), 'Invalid controller phase')
        with self.q.transaction():
            if completion_review is not None:
                require(phase=='review' and completion_review in INSPECTION_REASONS, 'Invalid completion review')
                previous=self.q.db.execute('SELECT phase, detail FROM live_runs WHERE match_id=?',(mid,)).fetchone()
                if previous and previous[0] not in ('completed','closed_review') and tuple(previous)!=(phase,detail):
                    self.q.event('ranked_result_inspection',mid,{'stage':'queue_completion','reason':completion_review})
            self.q.db.execute("UPDATE live_runs SET phase=?,detail=?,updated=? WHERE match_id=? AND phase NOT IN ('completed','closed_review')",(phase,detail,self.q.now(),mid))

    def finish(self,mid,path):
        assignment=self.assignment(mid)
        verdict=report_verdict(path,assignment,shared_resources=self.shared_resources_required)
        from live_awards import read_award
        verdict['award']=read_award(Path('/var/lib/shadowrun-ranked-live'),assignment,verdict)
        with self.q.transaction():
            old=self.launch_record(mid)
            require(old is not None,'Missing launch record')
            if old['phase']=='completed':
                require(json.loads(old['outcome'])==verdict,'Completed result changed')
                return
            require(self.q._match(mid)['status']=='starting','No claimed game to complete')
            self.q.db.execute("UPDATE live_runs SET phase='completed',detail='Result saved; private server closed',outcome=?,updated=? WHERE match_id=?",(canonical(verdict),self.q.now(),mid))
            self.q.db.execute("UPDATE matches SET status='diagnostic_complete' WHERE id=?",(mid,))
            self.q.db.execute("UPDATE launches SET state='diagnostic_complete' WHERE match_id=?",(mid,))
            award=verdict['award']
            if 'same_server_receipts' in verdict:
                from series_queue import remember_series_maps
                remember_series_maps(self.q,mid,len(verdict['same_server_receipts']))
            if award.get('schema')=='shadowrun.ranked.series-map.v1':
                from series_queue import continuation
                continuation(self.q,mid,award,assignment)
            else:
                self.q.db.execute('DELETE FROM entries WHERE match_id=?',(mid,))
            self.q.event('ranked_game_completed',mid,{'terminal_score':verdict['terminal_score'],'rank_updates':award['rank_updates']})
            if self.repeat_matches:self.q._pump()


    def command(self,custom_id,actor,origin,**kwargs):
        if not self.repeat_matches and custom_id in ('rq2:join','rq2:resume','rq2:reset'):
            require(not self.q.db.execute("SELECT 1 FROM live_runs WHERE phase NOT IN ('completed','closed_review')" if self.repeat_matches else 'SELECT 1 FROM live_runs').fetchone(),
                    'The previous match is still running or needs inspection. No new game can start yet.')
        return super().command(custom_id,actor,origin,**kwargs)

    def board(self):
        model=super().board()
        model['title']='Shadowrun RE — Live Two-Account Test'
        model['description']=model['description'].replace('Private queue test • No game server or rating updates.',
            'Private live test • Accept + join voice starts a server. No Elo changes.')
        runs=list(self.q.db.execute("SELECT * FROM live_runs WHERE phase NOT IN ('completed','closed_review')" if self.repeat_matches else 'SELECT * FROM live_runs'))
        if runs and not self.repeat_matches:
            model['description']=('Current match: ' if self.repeat_matches else 'One-match test: ')+runs[0]['detail']+'\nSee the match post below. No Elo changes.'
            model['buttons']=[]
        elif self.repeat_matches:
            count=self.q.db.execute("SELECT COUNT(*) FROM live_runs WHERE phase='completed'").fetchone()[0]
            model['description']+=f'\n\nActive/resolving matches: {len(runs)}. Completed: {count}. Each match is independent.'
        return model

    def match_model(self,mid):
        run=self.launch_record(mid)
        if run:
            titles={'preparing':'Preparing your private server','recovering':'Checking server status',
                    'in_progress':'Match in Progress','match_complete':'Match Complete','ready':'Server Ready','completed':'Match complete — result saved','review':'Test needs inspection','closed_review':'Closed — result held for inspection'}
            description=run['detail']+'\n'
            if run['phase']=='ready':
                description+='Open the server browser. Ready BOTH manually in game.\n'
            for team,label in ((0,'RNA'),(1,'Lineage')):
                rows=self.q.db.execute('SELECT discord_id FROM members WHERE match_id=? AND team=?',(mid,team))
                description+='\n'+label+': '+' '.join('<@'+r[0]+'>' for r in rows)
            if run['outcome']:
                score=json.loads(run['outcome'])['terminal_score']
                description+=f'\n\nFinal score: RNA {score[0]} — {score[1]} Lineage'
            description+='\n\nSingle full match. No Elo updates. Keep the bot window open.'
            return {'title':titles[run['phase']],'description':description,'buttons':[]}
        model=super().match_model(mid)
        model['description']=model['description'].replace('Private pilot only. No game server or Elo changes.',
            'Both accepting and joining voice starts one private server. No Elo changes.')
        return model
