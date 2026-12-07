"""Bounded Wine resource-open metadata. Never retain read/write buffers or environment."""
import json
import os
import re

LIMIT = 1024 * 1024
ASSET = re.compile(r'\.(?:toc|data|pws|srr)(?:["\s]|$)', re.I)
EVENT = re.compile(r'^([0-9a-f]+):(?:trace|warn|err):file:(CreateFile[AW]|NtCreateFile|NtOpenFile)\s+(.*)$', re.I)


class Filter:
    def __init__(self):
        self.pending = {}

    def select(self, line):
        match = EVENT.match(line)
        if not match:
            return None
        tid, function, detail = match.groups()
        # Entry lines include a filename; return lines contain only status/handle.
        is_return = re.match(r'^(?:=|return\b|->)', detail, re.I) is not None
        if is_return:
            if not self.pending.get(tid):
                return None
        else:
            asset = ASSET.search(detail) is not None
            if len(self.pending) >= 256 and tid not in self.pending:
                return None
            self.pending[tid] = asset
            if not asset:
                return None
        return {'thread': tid, 'function': function, 'detail': detail[:2000]}


def capture(stream, target):
    """Keep draining after the cap, so a full diagnostic pipe cannot block Wine."""
    selector = Filter()
    pending = b''
    dropping = False
    written = 0
    capped = False
    with target.open('xb', buffering=0) as out:
        while True:
            chunk = os.read(stream.fileno(), 8192)
            if not chunk:
                break
            parts = chunk.split(b'\n')
            for index, part in enumerate(parts):
                ended = index < len(parts) - 1
                if not dropping:
                    pending += part
                    if len(pending) > 4096:
                        pending = b''
                        dropping = True
                if ended:
                    if not dropping and not capped:
                        event = selector.select(pending.decode('utf-8', 'replace'))
                        if event:
                            data = (json.dumps(event) + '\n').encode()
                            if written + len(data) > LIMIT - 100:
                                out.write(b'{"diagnostic":"resource trace size limit reached"}\n')
                                capped = True
                            else:
                                out.write(data)
                                written += len(data)
                    pending = b''
                    dropping = False
