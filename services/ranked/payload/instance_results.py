"""RI4: RS1 reader bound to the controller's exact temporary game; no discovery.
All memory is read-only. Never attaches a debugger, pauses a game or awards ranks.
"""
import json
from pathlib import Path
import tarfile
import time
import lifecycle as life
import observer as rs
import export_results as rx

DLL_HASH = '778c888fc42383b2c9e6e5a80c9766d191433eb5cf06f3961feb035e8b6b9f10'
RANKED_EXE_HASH = '0af3c63910ceca30880184b2cd1943bfd8828f38a4353cd0b42ef43f6b5fdfc8'
# Each previous ranked DLL was paired with the original executable.
HISTORICAL_DLL_HASHES = frozenset(('bf5d4f29551aed145f6efa42deb68f8db446fb95d5f45a1656518c67455bf345', 'add347dc115730ebf4918c8ea67804c9541b8d80e6827c7f5f7d05d5353f9ea6', 'edb6e356038e79b3627e6816bef707a6a8b51b664a089698477a074f5fbd0303', 'e1a5fc332fe3a4a14c4b2ac027f540ed56f805e281bbdc91e511eb53d9e5478c', '714a0f719c40fcfa3f4e844df5f83c513c53e47d76be2a441ed9e5030e800357', '8213174827d7f5c68823af1aac7bf06b3f5480c19c9fa996835c7ca32df81de5'))


def capture_hashes_ok(value):
    if not isinstance(value, dict) or set(value) != {'shadowrun.exe', 'xlive.dll'}:
        return False
    exe, dll = value['shadowrun.exe'], value['xlive.dll']
    if exe == RANKED_EXE_HASH:
        return dll in (DLL_HASH, 'f1f9ef0070351875a37ad6d95354bd2b95b9db1e5662aa186d7aec9af69beb9e', '2caf404f48779f3f38bb652f17cb72703d5557f5d71f47dfd26abe0fdbc943a7', '6648b310eb5a6f80c9bfbb82a2b928b08a9421034d3f405f468fdb1c3cd66a4b', '7ba429488f5bd1b09e01e1e30cbfe094368a3b861ed2ff30c015b63de27bc5cd', 'e87f44829a3752bdd759cb9b3290e5267effe42269225dbf17cdf9be4d06aebf', '917f9c8a7808847002582f334b967a2cd274d8a8f14689a74bfb8f61acb83f9e', '3e33e1fd2913358ae45f1f9bfff87b411c872669cdf2f7861908b20622a5958a', '2842c87c8c863a75513894b29cfd6cb52d744063c381317569aec389e5d52e52', 'f50707a49df7ff37f5d6251351563317f6b5b618bd3a247b6645e0d66a0ccf0a')
    return exe == rs.SERVER_EXE_HASH and isinstance(dll, str) and dll in HISTORICAL_DLL_HASHES

INTERVAL = 0.5
MAX_BYTES = 32 * 1024 * 1024
MAX_LINE = 1024 * 1024
MAX_EVENTS = 2000


def check_identity(pid, ticks, root, unit, proc=Path('/proc')):
    # Only a generated test unit/path is eligible; never the perpetual server.
    run_id = unit.removeprefix('shadowrun-ri3-').removesuffix('.service')
    life.require(unit == life.unit_name(run_id) and root == life.BASE/run_id,
                 'Result reader requires the exact temporary unit and directory')
    process = proc/str(pid)
    life.require(rs.start_ticks(pid, proc) == ticks, 'Result process exited or was replaced')
    group = '/system.slice/' + unit
    groups = [line.split(':', 2)[2] for line in (process/'cgroup').read_text().splitlines()
              if line.startswith('0::')]
    life.require(len(groups) == 1 and (groups[0] == group or groups[0].startswith(group+'/')),
                 'Result process is outside the assigned test unit')
    life.require((process/'cwd').resolve() == root/'game', 'Result process directory changed')
    life.require(rs.is_dedicated((process/'cmdline').read_bytes()), 'Result process is not the dedicated game')
    prefix = [v.split(b'=', 1)[1] for v in (process/'environ').read_bytes().split(b'\0')
              if v.startswith(b'WINEPREFIX=')]
    life.require(prefix == [str(root/'wine').encode()], 'Result process Wine prefix changed')
    return group


def verify_maps(pid, root):
    maps = rs.mappings(pid)
    hashes = {}
    for name, filename, digest in (('shadowrun.exe', 'Shadowrun.exe', RANKED_EXE_HASH),
                                    ('xlive.dll', 'xlive.dll', DLL_HASH)):
        paths = {Path(path.replace('\\040', ' ')) for _, _, _, _, path in maps
                 if path.rsplit('/', 1)[-1].lower() == name}
        expected = root/'game'/filename
        life.require(paths == {expected} and not expected.is_symlink(),
                     'Result reader mapped binary mismatch: '+name)
        hashes[name] = rs.verify_file(expected, digest)
    return rs.image_base(maps, 'shadowrun.exe'), hashes


class Capture:
    def __init__(self, pid, ticks, root, unit, output, run_id):
        self.pid, self.ticks, self.root, self.unit = pid, ticks, root, unit
        self.output = Path(output)
        self.folder = self.output/'scoreboard'
        self.folder.mkdir(mode=0o700)
        self.mem = self.stream = self.reader = None
        self.finished = False
        self.began = time.monotonic()
        self.next_sample = self.began
        self.last_event = -1e9
        self.previous = None
        self.bytes = 0
        self.counts = dict(accepted_samples=0, observed_samples=0, events=0, rejected_samples=0)
        self.rejected = {}
        self.meta = dict(schema='shadowrun.rs1.observation.v1', version='RS1', collector='RI4a',
                         run_id=run_id, started_utc=rs.utc(), authoritative_results=False,
                         rank_updates=False, capture_scope='controller_assigned_test_process',
                         interval_seconds=INTERVAL, maximum_seconds=720,
                         consistency='two_equal_reads_without_native_lock; transitions may be missed')
        # Initialization is separate so the owner can always finalize an error report.

    def start(self):
        group = check_identity(self.pid, self.ticks, self.root, self.unit)
        life.require(self.meta['run_id'] == self.root.name, 'Result run ID mismatch')
        base, hashes = verify_maps(self.pid, self.root)
        self.mem = rs.Memory(self.pid)
        life.require(self.mem.ticks == self.ticks, 'Result process changed while opening memory')
        rs.validate_image(self.mem, base)
        check_identity(self.pid, self.ticks, self.root, self.unit)
        self.meta.update(pid=self.pid, process_start_ticks=self.ticks, service=self.unit,
                         control_group=group, image_base_hex=f'{base:08x}', sha256=hashes,
                         boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        self.stream = rs.open_exclusive(self.folder/'observations.jsonl')
        self.reader = rs.ScoreboardReader(self.mem, base)
        print('RI4 scoreboard capture active: exact temporary process verified; read-only.', flush=True)

    def preserve_match_report(self):
        # The game directory is disposable. Keep observations separate from Elo inputs.
        import os
        import re
        import stat
        try:
            output=self.output/'match-diagnostics.log'
            if (self.root.parent==Path('/opt/shadowrun-ri3-test') and
                    re.fullmatch('[0-9a-f]{32}',self.root.name)):
                durable=Path('/var/lib/shadowrun-ranked-live/match-diagnostics')
                if durable.is_dir():
                    output=durable/(self.root.name+'-'+self.output.name+'.log')
            seen=getattr(self,'report_offsets',{})
            self.report_offsets=seen
            for path in sorted((self.root/'game').glob('Shadowrun-match-*.log')):
                if not re.fullmatch(r'Shadowrun-match-\d{8}-0x[0-9A-Fa-f]{8}-0x[0-9A-Fa-f]{8}\.log',path.name):continue
                with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as src:
                    info=os.fstat(src.fileno())
                    if not stat.S_ISREG(info.st_mode):continue
                    ident=(info.st_dev,info.st_ino)
                    pos=seen.get(ident,0);src.seek(pos)
                    data=src.read(1024*1024)
                    end=data.rfind(b'\n')+1
                    if not end:continue
                    fd=os.open(output,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,'ab') as dst:dst.write(data[:end])
                    seen[ident]=pos+end
        except OSError as exc:
            if not getattr(self,'report_warned',False):
                print('Match diagnostics could not be saved:',exc,flush=True)
                self.report_warned=True

    def poll(self, now=None):
        now = time.monotonic() if now is None else now
        if now < self.next_sample:
            return
        self.next_sample = now + INTERVAL
        self.preserve_match_report()
        check_identity(self.pid, self.ticks, self.root, self.unit)
        try:
            sample = self.reader.stable()
            # If the process changed during either read, do not retain the sample.
            check_identity(self.pid, self.ticks, self.root, self.unit)
        except rs.InvalidSample as exc:
            reason = str(exc)
            self.rejected[reason] = self.rejected.get(reason, 0) + 1
            self.counts['rejected_samples'] += 1
            return
        self.counts['accepted_samples'] += 1
        self.counts['observed_samples'] += int(sample['status'] == 'observed')
        if sample == self.previous and now-self.last_event < 5:
            return
        changed = [key for key in sample if self.previous is None or sample[key] != self.previous.get(key)]
        event = dict(sequence=self.counts['events']+1, utc=rs.utc(),
                     elapsed_seconds=round(now-self.began, 6),
                     kind='heartbeat' if sample == self.previous else 'observation',
                     changed_fields=changed, snapshot=sample)
        line = json.dumps(event, ensure_ascii=False, allow_nan=False, separators=(',', ':'))+'\n'
        size = len(line.encode('utf-8'))
        life.require(size <= MAX_LINE and self.bytes+size <= MAX_BYTES and self.counts['events'] < MAX_EVENTS,
                     'Result capture size limit reached; partial observations preserved')
        self.stream.write(line)
        self.stream.flush()
        self.bytes += size
        self.counts['events'] += 1
        self.previous, self.last_event = sample, now
        if any(key != 'scoreboard' for key in changed):
            print('RI4 observed: phase=%s round=%s players=%s' %
                  (sample.get('phase_raw', '-'), sample.get('round_counter_raw', '-'),
                   len(sample.get('players', []))), flush=True)

    def finish(self, reason, error=None):
        self.preserve_match_report()
        life.require(not self.finished, 'Result capture already finished')
        self.finished = True
        try:
            if self.stream is not None:
                self.stream.close()
        finally:
            if self.mem is not None:
                self.mem.close()
        if not (self.folder/'observations.jsonl').exists():
            with rs.open_exclusive(self.folder/'observations.jsonl'):
                pass
        self.meta.update(self.counts)
        self.meta.update(finished_utc=rs.utc(), stop_reason=reason, rejected_reasons=self.rejected)
        if error:
            self.meta['error'] = error
        elif not self.counts['observed_samples']:
            self.meta['error'] = 'No valid in-session observations; cannot validate match results.'
        rs.write_json(self.folder/'capture.json', self.meta)
        archive = self.output/'scoreboard-capture.tar.gz'
        with tarfile.open(archive, 'x:gz') as tar:
            for name in ('capture.json', 'observations.jsonl'):
                tar.add(self.folder/name, arcname='scoreboard/'+name)
        summary = dict(self.counts, archive=archive.name, rank_updates=False, rating_ready=False,
                       capture_ok='error' not in self.meta)
        if 'error' in self.meta:
            summary['error'] = self.meta['error']
        try:
            source, meta, events = rx.load_archive(archive)
            exported = rx.export(meta, events, source)
            rs.write_json(self.output/'match-observations.json', exported)
            summary.update(export='match-observations.json', source_archive_sha256=source,
                           matches=[dict(status=m['status'], mode=m['mode_display'],
                                         score=m['terminal_score'], humans=len(m['humans']),
                                         bots=len(m['bots']), review_flags=m['review_flags'],
                                         terminal_span_seconds=m['terminal_observation_span_seconds'])
                                    for m in exported['matches']])
        except Exception as exc:
            summary.update(capture_ok=False, export_error=type(exc).__name__+': '+str(exc))
        rs.write_json(self.output/'RESULTS-SUMMARY.json', summary)
        return summary
