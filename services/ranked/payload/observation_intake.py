"""RI5: exact-process capture -> isolated RX2 evidence inbox, never ranked intake.

Bind before polling. Import only a finished archive after temporary-game cleanup.
A sealed archive hash and SQLite FULL commits permit replay after interruption.
No assignment, credential, network listener, rating write or public DB access.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import export_results as rx
import instance_results as capture
from result_inbox import Inbox, canonical, digest, hex_value, require, uid

FIELDS = ('run_id', 'version', 'capture_scope', 'service', 'boot_id', 'pid',
          'process_start_ticks', 'sha256', 'started_utc')


def private(path, directory=False):
    path = Path(path)
    info = path.lstat()
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
            'Expected private owned ' + ('directory' if directory else 'file'))
    return path


def read(path):
    private(path)
    require(path.stat().st_size <= 2*1024*1024, 'Metadata too large')
    return json.loads(path.read_text())


def write(path, value, exclusive=False):
    """Durable metadata; immutable binding/seal, replaceable diagnostic receipt."""
    raw = (canonical(value)+'\n').encode()
    if exclusive:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    else:
        fd, name = tempfile.mkstemp(prefix='.receipt-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.replace(name, path)
        finally:
            if os.path.exists(name): os.unlink(name)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def identity(meta):
    require(all(k in meta for k in FIELDS), 'Missing capture binding fields')
    value = {k:meta[k] for k in FIELDS}
    run = value['run_id']
    require(hex_value(run, 32) and int(run, 16) != 0, 'Invalid test run ID')
    require(value['service'] == 'shadowrun-ri3-'+run+'.service', 'Wrong temporary service')
    require(value['version'] == 'RS1' and value['capture_scope'] == 'controller_assigned_test_process',
            'Not a controller-assigned dedicated capture')
    require(uid(value['boot_id']) and all(type(value[k]) is int and value[k] > 0
            for k in ('pid','process_start_ticks')), 'Invalid process identity')
    require(capture.capture_hashes_ok(value['sha256']),
            'Unexpected executable or RI4a DLL')
    require(isinstance(value['started_utc'], str) and value['started_utc'], 'Missing start time')
    return value


def bind(output, meta):
    output = private(output, True)
    require('finished_utc' not in meta and not meta.get('events'), 'Bind before collecting observations')
    value = dict(schema='shadowrun.ri5.test_binding.v1', purpose='test_evidence_only',
                 capture=identity(meta), rank_updates=False, rating_ready=False)
    write(output/'INBOX-BINDING.json', value, exclusive=True)
    return value


def ingest(output):
    output = private(output, True)
    binding = read(output/'INBOX-BINDING.json')
    require(binding.get('schema') == 'shadowrun.ri5.test_binding.v1'
            and binding.get('purpose') == 'test_evidence_only'
            and binding.get('rank_updates') is False and binding.get('rating_ready') is False,
            'Wrong evidence-only binding')
    expected = identity(binding['capture'])
    archive = private(output/'scoreboard-capture.tar.gz')
    source, meta, events = rx.load_archive(archive)
    require(identity(meta) == expected, 'Finished capture differs from pre-capture process binding')
    require(meta.get('finished_utc') and meta.get('stop_reason') and not meta.get('error'),
            'Only a finished, non-error capture can enter the test inbox')
    report = rx.export(meta, events, source)
    require(report['matches'], 'No match observations; nothing to import')
    require(read(output/'match-observations.json') == report, 'Saved export differs from raw archive replay')
    seal = dict(schema='shadowrun.ri5.capture_seal.v1', source_archive_sha256=source,
                evidence_digest=digest(report), binding_digest=digest(binding))
    seal_path = output/'INBOX-SEAL.json'
    if seal_path.exists() or seal_path.is_symlink():
        require(read(seal_path) == seal, 'This run is already sealed to different capture evidence')
    else:
        write(seal_path, seal, exclusive=True)
    dbpath = output/'test-observation-inbox.sqlite3'
    if dbpath.exists() or dbpath.is_symlink(): private(dbpath)
    # Only untrusted import API is used. Ranked register/submit are never called.
    inbox = Inbox(dbpath)
    os.chmod(dbpath, 0o600)
    before = inbox.summary()
    require(all(before[k] == 0 for k in ('assignments','receipts','results_held_for_review','conflicts')),
            'Test inbox contains ranked state; refusing to use it')
    require(before['evidence_documents'] in (0,1), 'Unexpected evidence inbox contents')
    if before['evidence_documents']:
        with inbox.transaction() as db:
            row = db.execute('SELECT digest,document FROM evidence').fetchone()
            require(row['digest'] == digest(report) and row['document'] == canonical(report),
                    'Test inbox contains different evidence')
    first = inbox.import_evidence(report)
    # New DB object/connection: prove disk persistence and idempotent replay.
    reopened = Inbox(dbpath)
    second = reopened.import_evidence(report)
    summary = reopened.summary()
    with reopened.transaction() as db:
        row = db.execute('SELECT digest,document FROM evidence').fetchone()
        require(row['digest'] == digest(report) and row['document'] == canonical(report),
                'Stored evidence differs from capture')
    require(second['status'] == 'duplicate' and summary['evidence_documents'] == 1
            and all(summary[k] == 0 for k in ('assignments','receipts','results_held_for_review','conflicts')),
            'Evidence persistence or duplicate check failed')
    receipt = dict(schema='shadowrun.ri5.test_receipt.v1', intake_ok=True,
                   purpose='test_evidence_only', first_import=first, replay_import=second,
                   inbox=summary, source_archive_sha256=source, evidence_digest=digest(report),
                   reopened_verified=True, duplicate_verified=True, rank_updates=False,
                   rating_ready=False, source_trusted=False,
                   matches=[dict(observation_id=m['observation_id'], status=m['status'],
                                 mode=m['mode_display'], score=m['terminal_score'],
                                 humans=len(m['humans']), bots=len(m['bots']),
                                 review_flags=m['review_flags']) for m in report['matches']])
    write(output/'INBOX-RECEIPT.json', receipt)
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); os.umask(0o077)
    result = ingest(args.output)
    print('RI5 evidence stored; reopen and duplicate checks passed. No ranks updated.')
