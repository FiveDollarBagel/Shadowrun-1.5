"""RG6a: one complete diagnostic match -> durable local receipt -> grace -> stop.
No network endpoint, ranked assignment, ranking writes or service-stop calls.
The controller alone stops its already validated temporary unit.
"""
import hashlib
import json
import os
from pathlib import Path
import time
import assigned_results as ar
import export_results as rx
import observation_intake as storage
from result_inbox import Inbox, canonical, digest
import ready_capture

RESULTS_GRACE_SECONDS = 30
CHECKPOINT_DELAY_SECONDS = 6
RETRY_SECONDS = 3
MAX_CHECKPOINTS = 3


def fsync_tree(folder):
    for p in sorted(folder.rglob('*')):
        if p.is_file():
            with p.open('rb') as f: os.fsync(f.fileno())
    for p in [*sorted((x for x in folder.rglob('*') if x.is_dir()), reverse=True), folder, folder.parent]:
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)


def save_result(folder, run_id):
    """Idempotent diagnostic evidence import with reopen verification and receipt.
    The supplied candidate is immutable; retry the SAME candidate after errors.
    """
    folder = storage.private(folder, True)
    summary = storage.read(folder/'ASSIGNED-RESULTS.json')
    ar.require(summary['run_id'] == run_id and summary['complete_diagnostic_matches'] == 1
               and len(summary['matches']) == 1 and summary['matches'][0]['status'] == 'complete_diagnostic'
               and summary['rank_updates'] is False and summary['rating_ready'] is False,
               'Only a complete diagnostic match may request normal shutdown')
    source, meta, events = rx.load_archive(folder/'scoreboard-capture.tar.gz')
    export = rx.export(meta, events, source)
    ar.require(meta['run_id'] == run_id and source == summary['source_archive_sha256']
               and storage.read(folder/'match-observations.json') == export, 'Result archive/export mismatch')
    ar.require(len(export['matches']) == 1 and export['matches'][0]['observation_id'] == summary['matches'][0]['observation_id'],
               'Result observation mismatch')
    # Replay readiness + native log evidence before trusting the diagnostic verdict.
    original_meta = storage.read(folder/'READY-SUMMARY.json')
    ar.require((folder/'ready-observations.jsonl').stat().st_size <= ar.MAX_BYTES, 'Readiness stream too large')
    original = [rx.parse(l) for l in (folder/'ready-observations.jsonl').read_text().splitlines()]
    controller = storage.read(folder/'CONTROLLER-EVIDENCE.json')
    _, _, checked_export, checked_summary = ar.analyze(original_meta, original, controller, source)
    ar.require(checked_export == export and checked_summary == summary, 'Result verdict replay mismatch')
    seal = {'schema':'shadowrun.rg6.local-evidence-receipt.v1', 'run_id':run_id,
            'format':'single_match', 'game_number':1, 'purpose':'diagnostic_evidence_only',
            'source_archive_sha256':source, 'evidence_digest':digest(export),
            'assignment_digest':digest(summary['assignment']), 'summary_digest':digest(summary),
            'observation_id':summary['matches'][0]['observation_id'],
            'native_game_id':summary['matches'][0]['native_game_id'],
            'terminal_score':summary['matches'][0]['terminal_score'],
            'backend_ranked_acknowledgement':False, 'rank_updates':False, 'rating_ready':False,
            'local_store_reopened_verified':True}
    receipt = folder/'RESULT-RECEIPT.json'
    if receipt.exists() or receipt.is_symlink():
        ar.require(storage.read(receipt) == seal, 'Existing receipt conflicts; preserved')
    dbpath = folder/'test-result-inbox.sqlite3'
    if dbpath.exists() or dbpath.is_symlink(): storage.private(dbpath)
    db = Inbox(dbpath);os.chmod(dbpath,0o600)
    state = db.summary()
    ar.require(all(state[k] == 0 for k in ('assignments','receipts','results_held_for_review','conflicts')),
               'Diagnostic store contains ranked state')
    with db.transaction() as tx:
        rows = tx.execute('SELECT digest,document FROM evidence').fetchall()
        ar.require(not rows or len(rows)==1 and rows[0]['digest']==digest(export)
                   and rows[0]['document']==canonical(export), 'Different evidence already stored')
    # Flush source proof before publishing the database acknowledgement.
    fsync_tree(folder)
    db.import_evidence(export)
    reopened = Inbox(dbpath)
    with reopened.transaction() as tx:
        rows = tx.execute('SELECT digest,document FROM evidence').fetchall()
        ar.require(len(rows)==1 and rows[0]['digest']==digest(export)
                   and rows[0]['document']==canonical(export), 'Durable evidence readback mismatch')
    if not receipt.exists(): storage.write(receipt, seal, exclusive=True)
    fsync_tree(folder)
    ar.require(storage.read(receipt)==seal,'Durable receipt readback mismatch')
    return seal


class Lifecycle:
    def __init__(self, capture, controller, output, root, clock=time.monotonic, saver=save_result, require_delivery=False):
        self.capture,self.controller,self.output,self.root = capture,controller,Path(output),root
        self.clock,self.saver=clock,saver
        self.require_delivery=require_delivery
        self.label="RD2" if require_delivery else "RG6a"
        self.terminal_at=None;self.next_attempt=0;self.attempts=0;self.candidate=None;self.receipt=None
        self.summary={'version':self.label,'format':'single_match','rank_updates':False,
                      'automatic_close_authorized':False,'state':'playing','save_errors':[],
                      'checkpoint_reviews':[],'stop_for_review':False}

    def review_stop(self, reason):
        elapsed=self.terminal_at is not None and self.clock()-self.terminal_at>=RESULTS_GRACE_SECONDS
        self.summary.update(state='review_required_collecting' if elapsed else 'review_results_grace',stop_for_review=elapsed,review_stop_reason=reason)
        print(self.label+': result is preserved for review; keeping the results grace period before stopping this test. This is NOT acknowledged completion. '+reason,flush=True)

    def poll(self):
        now=self.clock()
        game=(self.capture.previous or {}).get('game',{})
        terminal=game.get('status')=='observed' and game.get('phase_raw')==9
        if self.terminal_at is None:
            if not terminal:return False
            self.terminal_at=now;self.summary['state']='final_results'
            print(self.label+': match finished. Saving results; automatic close no earlier than 30 seconds. Keep this window open.',flush=True)
        if self.receipt is not None:
            if now-self.terminal_at >= RESULTS_GRACE_SECONDS:
                self.summary.update(state='delivered_ready_to_close' if self.require_delivery else 'saved_ready_to_close',automatic_close_authorized=True)
                return True
            return False
        if self.summary.get('review_stop_reason'):
            if now-self.terminal_at>=RESULTS_GRACE_SECONDS:
                self.summary.update(state='review_required_collecting',stop_for_review=True)
            return False
        if self.candidate is None and not terminal and now-self.terminal_at>=15:
            self.review_stop('Final phase ended before a valid checkpoint was saved.');return False
        if now<self.next_attempt or now-self.terminal_at<CHECKPOINT_DELAY_SECONDS:return False
        self.next_attempt=now+RETRY_SECONDS
        try:
            if self.candidate is None:
                if not terminal or self.attempts>=MAX_CHECKPOINTS:return False
                self.attempts+=1
                folder=self.output/('final-result-'+str(self.attempts))
                self.capture.checkpoint(folder)
                controller=dict(self.controller,readiness_log=ready_capture.native_logs(self.root))
                storage.write(folder/'CONTROLLER-EVIDENCE.json',controller,exclusive=True)
                verdict=ar.finalize(folder,controller)
                if verdict['complete_diagnostic_matches']!=1:
                    self.summary['checkpoint_reviews'].append({'attempt':self.attempts,'matches':verdict['matches']})
                    self.summary['state']='result_needs_review'
                    flags=sorted({f for m in verdict['matches'] for f in m.get('review_flags',[])})
                    print(self.label+': checkpoint '+str(self.attempts)+' needs review: '+(', '.join(flags) or 'No complete match found'),flush=True)
                    if self.attempts>=MAX_CHECKPOINTS:self.review_stop('Three checkpoint validations did not pass.')
                    return False
                self.candidate=folder
            receipt=self.saver(self.candidate,self.controller['run_id'])
            ar.require(receipt.get('run_id')==self.controller['run_id']
                       and receipt.get('local_store_reopened_verified') is True,
                       'Save did not confirm this run')
            if self.require_delivery:
                remote=receipt.get('delivery_receipt',{})
                ar.require(receipt.get('receiver_acknowledged') is True
                           and remote.get('run_id')==self.controller['run_id']
                           and remote.get('delivery_id')==self.controller['run_id']
                           and remote.get('schema')=='shadowrun.rd1.receipt.v1'
                           and remote.get('purpose')=='diagnostic_delivery_only'
                           and remote.get('backend_ranked_acknowledgement') is False
                           and remote.get('rating_ready') is False
                           and isinstance(receipt.get('evidence_digest'),str) and len(receipt['evidence_digest'])==64
                           and remote.get('rank_updates') is False
                           and remote.get('evidence_digest')==receipt.get('evidence_digest')
                           and remote.get('native_game_id')==receipt.get('native_game_id')
                           and remote.get('terminal_score')==receipt.get('terminal_score'),
                           'Independent receiver has not confirmed this final result')
            self.receipt=receipt
            self.summary.update(state='delivered_results_grace' if self.require_delivery else 'saved_results_grace',receipt=self.receipt,candidate=self.candidate.name)
            print('RD2: independent receiver confirmed the final result. Closing after the results grace period. No ranks updated.' if self.require_delivery else 'RG6a: result saved and verified in isolated VPS store. Closing after the results grace period. No ranks updated.',flush=True)
        except (OSError,ValueError,RuntimeError) as exc:
            # Bounded diagnostic messages; frozen candidate reused on storage retry.
            self.summary['save_errors']=(self.summary['save_errors']+[type(exc).__name__+': '+str(exc)])[-10:]
            self.summary['state']='save_retry_pending'
            if getattr(exc,'result_review_required',False):self.review_stop(str(exc))
            if self.candidate is None and self.attempts>=MAX_CHECKPOINTS:self.review_stop('Checkpoint attempts exhausted after capture/export errors.')
            if not self.summary.get('review_stop_reason'):
                print(self.label+': result not yet acknowledged; retrying. '+type(exc).__name__+': '+str(exc)[:240],flush=True)
        return False
