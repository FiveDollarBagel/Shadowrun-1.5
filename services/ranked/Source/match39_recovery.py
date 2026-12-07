"""Revalidate the exact inspected Match #0039; retain its original archive.

No synthesized gameplay or normal-shutdown claims. The original process,
readiness, completion and cleanup evidence is replayed by the normal receiver
and live award code before a rating transaction is permitted.
"""
import base64
import hashlib
import gzip
import io
import json
import sys
from pathlib import Path
import tarfile

MID=''  # Case pin omitted from the shareable catalog.
ORIGINAL_SHA=''  # Case pin omitted from the shareable catalog.
SCHEMA='shadowrun.rde6r.reviewed-result.v1'
NATIVE_ID=''  # Case pin omitted from the shareable catalog.

def require(ok,msg):
    if not ok:raise ValueError(msg)
def digest(data):return hashlib.sha256(data).hexdigest()
def canonical(obj):return json.dumps(obj,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':'))

def members(data,wanted):
    require(0<len(data)<=64*1024*1024,'Report size limit')
    found={};total=0
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as tar:
        for i,m in enumerate(tar):
            total+=m.size
            require(i<1000 and total<=128*1024*1024,'Expanded report limit')
            if m.name in wanted:
                require(m.name not in found and m.isfile() and 0<m.size<=64*1024*1024,'Invalid report member')
                found[m.name]=tar.extractfile(m).read()
    require(set(found)==set(wanted),'Missing report evidence')
    return found

def original_payload(data,assignment,expected_slot=None):
    require(digest(data)==ORIGINAL_SHA,'Not the inspected Match #0039 archive')
    folder='final-result-3/'
    files=members(data,['RD2-REPORT.json','delivery/PREMATCH-BINDING.json',
        folder+'READY-SUMMARY.json',folder+'ready-observations.jsonl',
        folder+'CONTROLLER-EVIDENCE.json',folder+'scoreboard-capture.tar.gz'])
    report=json.loads(files['RD2-REPORT.json'])
    require(assignment['run_id']==MID and report['run_id']==MID and report['assignment']==assignment,'Wrong recovery assignment')
    if expected_slot is not None:require(report['instance_slot']==expected_slot,'Wrong recovery slot')
    require(report.get('rank_updates') is False and report.get('stop_reason')=='result-review-required','Unexpected reviewed state')
    require(all(report.get(k) is True for k in ('infrastructure_passed','public_unchanged','test_stopped','copy_removed','startup_verified','assignment_environment_verified','shared_resource_mount_verified')),'Original startup/cleanup did not pass')
    require(report.get('resource_comparison',{}).get('shared_read_only') is True,'Original resource binding missing')
    require(report.get('results_capture',{}).get('capture_ok') is True,'Original capture failed')
    controller=json.loads(files[folder+'CONTROLLER-EVIDENCE.json'])
    keys=('run_id','assignment','unit','test_pid','test_ticks','assignment_environment_verified','startup_verified','readiness_log')
    payload={'schema':'shadowrun.rd1.delivery.v1','meta':json.loads(files[folder+'READY-SUMMARY.json']),
        'events':[json.loads(l) for l in files[folder+'ready-observations.jsonl'].splitlines()],
        'controller':{k:controller[k] for k in keys},
        'archive_b64':base64.b64encode(files[folder+'scoreboard-capture.tar.gz']).decode()}
    binding=json.loads(files['delivery/PREMATCH-BINDING.json'])
    return payload,binding,report

def replay(data,assignment,expected_slot=None):
    # hosted_bot.py starts with Source on sys.path. Resolve replay modules
    # relative to this trusted installed helper, never the working directory.
    # Keep this path local to the synchronous replay; normal bot imports retain
    # their existing precedence after validation.
    payload_dir=str(Path(__file__).resolve().parents[1]/'payload')
    added=payload_dir not in sys.path
    if added:sys.path.append(payload_dir)
    try:
        import delivery
        payload,binding,report=original_payload(data,assignment,expected_slot)
        exported,summary=delivery.validate(payload,binding['binding'])
    finally:
        if added:sys.path.remove(payload_dir)
    final=summary['matches'][0]
    require(final['native_game_id']==NATIVE_ID and final['terminal_score']==[6,1]
        and final['winner_team_raw']==0 and final['review_flags']==[] and final.get('rating_mode')=='match_rejoin_stats_v1'
        and final.get('match_rejoin_proof',{}).get('valid') is True,'Replayed result differs from inspected finish')
    return payload,binding,report,exported,summary

def make_archive(original,receipt):
    marker={'schema':SCHEMA,'run_id':MID,'original_archive_sha256':ORIGINAL_SHA,
        'checkpoint':'final-result-3','reason':'Post-match departures validated with installed RDE6 against unchanged native player records and complete final performance statistics',
        'rank_updates':False,'receipt':receipt}
    stream=io.BytesIO()
    with gzip.GzipFile(fileobj=stream,mode='wb',mtime=0) as compressed, tarfile.open(fileobj=compressed,mode='w') as tar:
        for name,data in [('RDE6R-RECOVERY.json',(canonical(marker)+'\n').encode()),('original-report.tar.gz',original)]:
            info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o600;info.mtime=0
            tar.addfile(info,io.BytesIO(data))
    return stream.getvalue()

def verdict(path,assignment,expected_slot=None):
    raw=Path(path).read_bytes();files=members(raw,['RDE6R-RECOVERY.json','original-report.tar.gz'])
    marker=json.loads(files['RDE6R-RECOVERY.json'])
    require(marker.get('schema')==SCHEMA and marker.get('run_id')==MID
        and marker.get('original_archive_sha256')==ORIGINAL_SHA
        and marker.get('checkpoint')=='final-result-3' and marker.get('rank_updates') is False,'Invalid reviewed-result marker')
    payload,_,_,exported,_=replay(files['original-report.tar.gz'],assignment,expected_slot)
    receipt=marker['receipt']
    require(receipt.get('schema')=='shadowrun.rd1.receipt.v1' and receipt.get('run_id')==MID
        and receipt.get('delivery_id')==MID and receipt.get('native_game_id')==NATIVE_ID
        and receipt.get('terminal_score')==[6,1] and receipt.get('purpose')=='diagnostic_delivery_only'
        and receipt.get('payload_sha256')==digest(canonical(payload).encode())
        and receipt.get('evidence_digest')==digest(canonical(exported).encode())
        and all(receipt.get(k) is False for k in ('rank_updates','rating_ready','backend_ranked_acknowledgement')),
        'Reviewed receipt is not bound to the original raw capture')
    return {'terminal_score':receipt['terminal_score'],'receipt':receipt,'archive_sha256':digest(raw)}
