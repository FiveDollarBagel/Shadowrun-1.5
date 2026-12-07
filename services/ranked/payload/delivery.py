"""RD1 private, same-VPS diagnostic delivery. No ranked authorization or ratings.
HMAC authenticates a coordinator-issued delivery capability, NOT historical gameplay.
Only a local UNIX socket is supported. No public listener or generic HTTP client.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
import socket
import sqlite3
import struct
import sys
import tempfile
import time
from contextlib import contextmanager
import assigned_results as ar
import export_results as rx
import observation_intake as storage

MAX_FRAME = 96 * 1024 * 1024
TIMEOUT = 8
DOMAIN = b'shadowrun-rd1-v1\0'


def raw(value):
    return rx.canonical(value).encode('utf-8')


def sha(value):
    return hashlib.sha256(raw(value)).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Duplicate JSON field')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs, parse_constant=rx.fail_constant)


def envelope(key, kind, value):
    return {'body': value, 'mac': hmac.new(bytes.fromhex(key), DOMAIN + kind.encode() + b'\0' + raw(value), hashlib.sha256).hexdigest()}


def authenticate(key, kind, message):
    require(isinstance(message, dict) and set(message) == {'body', 'mac'}, 'Bad envelope')
    expected = envelope(key, kind, message['body'])['mac']
    require(isinstance(message['mac'], str) and hmac.compare_digest(expected, message['mac']), 'Authentication rejected')
    return message['body']


def exact(sock, count):
    chunks = []
    while count:
        data = sock.recv(min(count, 65536))
        if not data:
            raise ConnectionError('Connection ended before receipt')
        chunks.append(data); count -= len(data)
    return b''.join(chunks)


def receive(sock):
    size = struct.unpack('!I', exact(sock, 4))[0]
    require(0 < size <= MAX_FRAME, 'Frame limit')
    return strict_json(exact(sock, size))


def send(sock, value):
    data = raw(value)
    require(0 < len(data) <= MAX_FRAME, 'Frame limit')
    sock.sendall(struct.pack('!I', len(data)) + data)


@contextmanager
def database(path):
    path = Path(path)
    storage.private(path.parent, True)
    if path.exists() or path.is_symlink():
        storage.private(path)
    # Parent is private; exclusive, no-follow creation prevents replacing a link.
    if not path.exists():
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except FileExistsError:
            storage.private(path)
    con = sqlite3.connect(path, timeout=5, isolation_level=None)
    try:
        con.execute('PRAGMA synchronous=FULL')
        con.execute('PRAGMA journal_mode=DELETE')
        yield con
    finally:
        con.close()
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def binding(payload):
    meta = payload['meta']
    return {'run_id':meta['run_id'], 'unit':meta['unit'], 'pid':meta['pid'],
            'process_start_ticks':meta['process_start_ticks'], 'boot_id':meta['boot_id'],
            'binaries':meta['sha256'], 'assignment_digest':sha(meta['assignment'])}


def validate(payload, expected):
    require(isinstance(payload, dict) and set(payload) == {'schema','meta','events','controller','archive_b64'}, 'Bad payload fields')
    require(payload['schema'] == 'shadowrun.rd1.delivery.v1', 'Bad schema')
    require(binding(payload) == expected, 'Wrong assigned process or roster')
    data = base64.b64decode(payload['archive_b64'], validate=True)
    require(len(data) <= 8*1024*1024, 'Archive limit')
    # Read an exact archive, never extract user-provided paths.
    with tempfile.TemporaryDirectory(prefix='rd1-validate-') as temp:
        path = Path(temp)/'capture.tar.gz'; path.write_bytes(data)
        source, meta, events = rx.load_archive(path)
    md, converted, export, summary = ar.analyze(payload['meta'], payload['events'], payload['controller'], source)
    require(md == meta and converted == events, 'Archive differs from raw capture')
    require(export == rx.export(meta, events, source), 'Export replay mismatch')
    require(summary['complete_diagnostic_matches'] == 1 and len(summary['matches']) == 1, 'Incomplete diagnostic result')
    require(summary['matches'][0]['status'] == 'complete_diagnostic', 'Unvalidated result')
    require(summary['rank_updates'] is False and summary['rating_ready'] is False, 'Ranks must remain disabled')
    return export, summary


def store(path, config, body):
    require(set(body) == {'delivery_id','payload'}, 'Bad request')
    require(body['delivery_id'] == config['delivery_id'], 'Wrong delivery capability')
    fingerprint = sha(body['payload'])
    with database(path) as con:
        con.execute('CREATE TABLE IF NOT EXISTS deliveries (delivery_id TEXT PRIMARY KEY, native_id TEXT NOT NULL UNIQUE, digest TEXT NOT NULL, payload TEXT NOT NULL, export TEXT NOT NULL, receipt TEXT NOT NULL)')
        old = con.execute('SELECT digest,receipt FROM deliveries WHERE delivery_id=?', (body['delivery_id'],)).fetchone()
    if old:
        if old[0] != fingerprint:
            return {'status':'conflict', 'rank_updates':False}
        return {'status':'accepted', 'receipt':strict_json(old[1])}
    export, summary = validate(body['payload'], config['binding'])
    match = summary['matches'][0]
    receipt = {'schema':'shadowrun.rd1.receipt.v1','delivery_id':body['delivery_id'],
               'run_id':summary['run_id'], 'payload_sha256':fingerprint,
               'evidence_digest':sha(export), 'native_game_id':match['native_game_id'],
               'terminal_score':match['terminal_score'], 'purpose':'diagnostic_delivery_only',
               'rank_updates':False, 'rating_ready':False, 'backend_ranked_acknowledgement':False}
    with database(path) as con:
        con.execute('BEGIN IMMEDIATE')
        try:
            old = con.execute('SELECT digest,receipt FROM deliveries WHERE delivery_id=?', (body['delivery_id'],)).fetchone()
            if old:
                con.rollback()
                return {'status':'accepted', 'receipt':strict_json(old[1])} if old[0] == fingerprint else {'status':'conflict','rank_updates':False}
            con.execute('INSERT INTO deliveries VALUES (?,?,?,?,?,?)', (body['delivery_id'], match['native_game_id'], fingerprint, rx.canonical(body['payload']), rx.canonical(export), rx.canonical(receipt)))
            con.commit()
        except sqlite3.IntegrityError:
            con.rollback()
            return {'status':'conflict','rank_updates':False}
        except BaseException:
            con.rollback(); raise
    # Acknowledgement follows the commit and a separate-connection readback.
    with database(path) as con:
        row = con.execute('SELECT digest,payload,export,receipt FROM deliveries WHERE delivery_id=?', (body['delivery_id'],)).fetchone()
        require(row == (fingerprint, rx.canonical(body['payload']), rx.canonical(export), rx.canonical(receipt)), 'Committed data readback mismatch')
    return {'status':'accepted', 'receipt':receipt}


def handle(folder, config, message, drop_reply=False):
    try:
        body = authenticate(config['key'], 'request', message)
        response = store(folder/'receiver.sqlite3', config, body)
        if drop_reply and response['status'] == 'accepted':
            os._exit(73)  # Diagnostic fault AFTER commit, BEFORE acknowledgement.
    except (ValueError,KeyError,TypeError,OverflowError,RecursionError,IndexError,AttributeError):
        response = {'status':'rejected','rank_updates':False}
    except (OSError,sqlite3.Error):
        response = {'status':'retry','rank_updates':False}
    return envelope(config['key'], 'receipt', response)


class Pipe:
    """Test-only framing adapter. Production rehearsal uses AF_UNIX."""
    def recv(self, size): return sys.stdin.buffer.read(size)
    def sendall(self, data):
        sys.stdout.buffer.write(data);sys.stdout.buffer.flush()


def serve(folder, drop_reply=False, seconds=120, socket_name="receiver.sock"):
    folder = storage.private(folder, True)
    config = storage.read(folder/'capability.json')
    require(socket_name == 'receiver.sock' or re.fullmatch(r'receiver-[0-9a-f]{16}\.sock', socket_name), 'Invalid socket name')
    sockpath = folder/socket_name
    # The controller removes only its known stale socket after process exit.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(sockpath)); os.chmod(sockpath, 0o600)
        listener.listen(8); listener.settimeout(.25)
        deadline = time.monotonic()+seconds
        try:
            while time.monotonic() < deadline:
                try: peer, _ = listener.accept()
                except socket.timeout: continue
                with peer:
                    peer.settimeout(TIMEOUT)
                    try:
                        response = handle(folder, config, receive(peer), drop_reply)
                        send(peer, response)
                    except (OSError,ValueError,RecursionError):
                        pass  # Malformed/partial frame gets no success receipt.
        finally:
            sockpath.unlink(missing_ok=True)


def enqueue(path, delivery_id, payload):
    require(len(raw(payload)) < MAX_FRAME-2048, 'Payload limit')
    with database(path) as con:
        con.execute('CREATE TABLE IF NOT EXISTS outbox (delivery_id TEXT PRIMARY KEY, digest TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL, receipt TEXT)')
        con.execute('BEGIN IMMEDIATE')
        try:
            old = con.execute('SELECT digest FROM outbox WHERE delivery_id=?',(delivery_id,)).fetchone()
            require(not old or old[0] == sha(payload), 'Queued result is immutable')
            if not old: con.execute('INSERT INTO outbox VALUES (?,?,?,?,NULL)',(delivery_id,sha(payload),rx.canonical(payload),'pending'))
            con.commit()
        except BaseException:
            con.rollback(); raise


def exchange(sockpath, key, body):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT);sock.connect(str(sockpath))
        send(sock,envelope(key,'request',body))
        return authenticate(key,'receipt',receive(sock))


def deliver(path, sockpath, config):
    with database(path) as con:
        row = con.execute('SELECT digest,payload,state,receipt FROM outbox WHERE delivery_id=?',(config['delivery_id'],)).fetchone()
    require(row is not None, 'No queued result')
    if row[2] == 'acknowledged':return strict_json(row[3])
    require(row[2] == 'pending', 'Result blocked for review')
    payload = strict_json(row[1]);require(sha(payload)==row[0], 'Outbox digest mismatch')
    response = exchange(sockpath,config['key'],{'delivery_id':config['delivery_id'],'payload':payload})
    if response['status'] in ('conflict','rejected'):
        with database(path) as con:
            con.execute("UPDATE outbox SET state='blocked' WHERE delivery_id=? AND digest=?",(config['delivery_id'],row[0]))
        raise ValueError('Delivery rejected; evidence retained for review')
    require(response['status']=='accepted','Receiver has not acknowledged; keep pending')
    receipt = response['receipt']
    require(receipt.get('schema')=='shadowrun.rd1.receipt.v1' and receipt.get('delivery_id')==config['delivery_id']
            and receipt.get('run_id')==config['binding']['run_id'] and receipt.get('payload_sha256')==row[0]
            and receipt.get('purpose')=='diagnostic_delivery_only' and receipt.get('rank_updates') is False
            and receipt.get('rating_ready') is False and receipt.get('backend_ranked_acknowledgement') is False,
            'Receipt does not acknowledge this diagnostic payload')
    with database(path) as con:
        con.execute("UPDATE outbox SET state='acknowledged',receipt=? WHERE delivery_id=? AND digest=? AND state='pending'",(rx.canonical(receipt),config['delivery_id'],row[0]))
    with database(path) as con:
        saved=con.execute('SELECT state,receipt FROM outbox WHERE delivery_id=?',(config['delivery_id'],)).fetchone()
        require(saved==('acknowledged',rx.canonical(receipt)),'Outbox acknowledgement readback failed')
    return receipt


if __name__ == '__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('--serve',type=Path,required=True)
    parser.add_argument('--drop-reply',action='store_true')
    parser.add_argument('--stdio-test',action='store_true')
    parser.add_argument('--socket-name',default='receiver.sock')
    args=parser.parse_args()
    if args.stdio_test:
        folder=storage.private(args.serve,True)
        config=storage.read(folder/'capability.json')
        send(Pipe(),handle(folder,config,receive(Pipe()),args.drop_reply))
    else:
        serve(args.serve,args.drop_reply,socket_name=args.socket_name)
