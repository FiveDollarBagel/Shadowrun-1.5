#!/usr/bin/env python3
"""GU3: immutable game and resource update, compatible with the PKG5 launcher."""
from pathlib import Path
import copy, fcntl, hashlib, json, os, shutil, sys, tempfile, time, urllib.parse
import pkg5_support as p



NAMES = {'xlive.dll'}
HERE = Path(__file__).resolve().parent.parent

def digest(data):
    return hashlib.sha256(data).hexdigest()

def encode(obj):
    return json.dumps(obj, indent=2).encode()

def game_identity(manifest):
    game = dict(manifest)
    game.pop('launcherSetupSha256', None)
    return digest(json.dumps(game, sort_keys=True, separators=(',', ':')).encode())

def descriptor(source):
    d = json.loads((source / 'patch.json').read_text())
    if d.get('schema') != 'shadowrun.gu3.patch.v1' or not p.re.fullmatch(r'(?:pkg5-\d{8}-\d{6}|[0-9]+\.[0-9]+(?:\.[0-9]+){0,2})', d.get('version', '')):
        raise ValueError('Invalid patch descriptor')
    if d.get('baseVersion') != '1.5.0.10' or d['version'] != '1.5.1.0':
        raise ValueError('This kit only publishes game 1.5.1.0 from 1.5.0.10')
    if set(d['files']) != NAMES or not p.re.fullmatch('[0-9a-f]{64}', d['baseManifestSha256']):
        raise ValueError('Invalid patch scope')
    if not isinstance(d.get('allowedBaseIdentities'),list) or not d['allowedBaseIdentities'] or any(not p.re.fullmatch('[0-9a-f]{64}',x) for x in d['allowedBaseIdentities']):
        raise ValueError('Invalid baseline identities')
    for name, item in d['files'].items():
        if item['mode'] != 'managed' or not isinstance(item['size'],int) or item['size'] <= 0 or not p.re.fullmatch('[0-9a-f]{64}',item['sha256']):
            raise ValueError('File policy changed')
    p.file_ok(source/'Payload/xlive.dll', d['files']['xlive.dll'])
    return d

def make_manifest(old, d):
    m = copy.deepcopy(old)
    m['version'] = d['version']
    found = set()
    for item in m['files']:
        name = item['path']
        if name in NAMES:
            found.add(name)
            item.update(d['files'][name])
            item['url'] = p.BASE + '/releases/' + m['version'] + '/' + urllib.parse.quote(name, safe='/')
    if found != NAMES:
        raise ValueError('Expected game files absent from baseline')
    return m

def source_file(root, item):
    name = p.safe_path(item['path'])
    prefix = p.BASE + '/releases/'
    url = item['url']
    if not url.startswith(prefix): raise ValueError('Unexpected source origin')
    suffix = url[len(prefix):]
    version, sep, encoded = suffix.partition('/')
    if not sep or not p.re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}|pkg5-\d{8}-\d{6}', version):
        raise ValueError('Invalid immutable source version')
    if encoded != urllib.parse.quote(name, safe='/'): raise ValueError('Source path differs')
    path = root / 'releases' / version / name
    p.no_links(path)
    return path

def verify_files(root, m):
    if m.get('schemaVersion') != 1 or m.get('executable') != 'Shadowrun.exe':
        raise ValueError('Unsupported game manifest')
    seen = set()
    for item in m['files']:
        name = p.safe_path(item['path'])
        if name.lower() in seen or item.get('mode') not in ('managed','seed'):
            raise ValueError('Duplicate path or invalid mode')
        seen.add(name.lower())
        p.file_ok(source_file(root, item), item)
    if not p.REQUIRED <= seen: raise ValueError('Missing required files')

def verify_https(m):
    # Verify the full bytes of each changed download, not just HTTP status.
    with tempfile.TemporaryDirectory() as work:
        for item in m['files']:
            if item['path'] not in NAMES:
                continue
            body = Path(work) / item['path']
            body.parent.mkdir(parents=True, exist_ok=True)
            p.run('curl', '--fail', '--silent', '--show-error', '--max-time', '240',
                  '--resolve', p.DOMAIN + ':443:127.0.0.1', '-o', str(body), item['url'])
            p.file_ok(body, item)
        headers = Path(work) / 'headers'
        body = Path(work) / 'range'
        item = next(i for i in m['files'] if i['path'] == 'd3d9.dll')
        p.run('curl', '--fail', '--silent', '--show-error', '--max-time', '30',
              '--range', '0-1', '--max-filesize', '2', '--resolve', p.DOMAIN + ':443:127.0.0.1',
              '-D', str(headers), '-o', str(body), item['url'])
        if body.read_bytes() != b'MZ' or not p.re.search(r'HTTP/\S+ 206\b', headers.read_text()):
            raise RuntimeError('HTTPS range verification failed')

def verify_pointer(expected):
    if p.curl(p.PREFIX + '/stable.json').encode() != expected:
        raise RuntimeError('Live HTTPS manifest differs')

def verify_release_directory(destination):
    actual = set()
    for path in destination.rglob('*'):
        p.no_links(path)
        if path.is_file():
            actual.add(path.relative_to(destination).as_posix())
    if actual != NAMES:
        raise ValueError('Immutable patch release contains missing or unexpected files')

def execute(action, source=HERE, root=p.ROOT, state=p.STATE,
            preflight=p.preflight, check_files=verify_https, check_pointer=verify_pointer):
    if action not in ('publish', 'rollback', 'preflight'):
        raise ValueError('Unsupported action')
    d = descriptor(source)
    preflight()
    for path in (root, state, root/'stable.json', root/'Shadowrun-Launcher-Setup.exe', root/'launcher-current.txt'):
        p.no_links(path)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = state/'publish.lock'; p.no_links(lock_path)
    backup = state/('gu3-' + d['version']); p.no_links(backup)
    with lock_path.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = (root/'stable.json').read_bytes()
        setup_before = p.sha(root/'Shadowrun-Launcher-Setup.exe')
        pointer_before = (root/'launcher-current.txt').read_bytes()
        old = json.loads(current)
        if action == 'preflight' or (action == 'rollback' and not backup.exists()):
            if old.get('version') == d['baseVersion'] and game_identity(old) in d['allowedBaseIdentities']:
                pass
            elif action == 'preflight' and old.get('version') == d['version']:
                p.no_links(backup/'stable.json'); p.no_links(backup/'published.json')
                saved_base = json.loads((backup/'stable.json').read_bytes())
                if (game_identity(saved_base) not in d['allowedBaseIdentities'] or
                    old != make_manifest(saved_base, d) or current != (backup/'published.json').read_bytes()):
                    raise RuntimeError('Published game does not match the expected update.')
            else:
                raise RuntimeError('The live game or rollback baseline differs from this kit.')
            if old['launcherSetupSha256'] != setup_before:
                raise RuntimeError('The live launcher and game manifest disagree.')
            verify_files(root, old); check_pointer(current)
            if action == 'preflight':
                print('Verified downloads host and current game '+old['version'], flush=True)
                return {'phase':'ready','version':old['version']}
            check_files(old)
            print('Verified existing rollback baseline '+old['version'], flush=True)
            return {'phase':'rolled_back','version':old['version'],'already_at_base':True}
        if action == 'rollback':
            p.no_links(backup/'stable.json')
            p.no_links(backup/'published.json')
            previous = (backup/'stable.json').read_bytes()
            expected = (backup/'published.json').read_bytes()
            if current not in (previous, expected):
                raise RuntimeError('A different release is now live; refusing stale rollback')
            old = json.loads(previous)
            if old.get('version') != d['baseVersion'] or game_identity(old) not in d['allowedBaseIdentities']:
                raise RuntimeError('Saved rollback baseline differs from this kit')
            if old['launcherSetupSha256'] != setup_before:
                raise RuntimeError('Launcher setup changed; refusing stale rollback')
            verify_files(root, old)
            check_files(old)
            p.atomic(root/'stable.json', previous)
            try:
                check_pointer(previous)
            except Exception:
                p.atomic(root/'stable.json', current)
                raise
            result = {'phase':'rolled_back', 'version':old['version'], 'backup':str(backup)}
        else:
            old = json.loads(current)
            # Repeat publication after an uncertain SSH response is safe.
            if old['version'] == d['version']:
                p.no_links(backup/'published.json')
                if current != (backup/'published.json').read_bytes():
                    raise RuntimeError('Release version collision')
                saved_base = json.loads((backup/'stable.json').read_bytes())
                if old != make_manifest(saved_base, d):
                    raise RuntimeError('Version already exists with a different payload')
                verify_release_directory(root/'releases'/d['version'])
                verify_files(root, old); check_files(old); check_pointer(current)
                result = {'phase':'published', 'version':old['version'], 'already_published':True, 'backup':str(backup)}
            else:
                if old.get('version') != d['baseVersion'] or game_identity(old) not in d['allowedBaseIdentities']:
                    raise RuntimeError('Live release changed since this kit was prepared. Nothing published.')
                # Full old-package validation also prevents private files entering a release.
                verify_files(root, old)
                if old['launcherSetupSha256'] != setup_before:
                    raise RuntimeError('Existing setup and game release do not match')
                m = make_manifest(old, d); expected = encode(m)
                destination = root/'releases'/m['version']; p.no_links(destination)
                if shutil.disk_usage(root).free < sum(i['size'] for i in d['files'].values()) + 64*1024*1024:
                    raise RuntimeError('Not enough free space for patch and working files')
                if not destination.exists():
                    stage = Path(tempfile.mkdtemp(prefix='.gu3-', dir=root/'releases'))
                    try:
                        for item in old['files']:
                            name = p.safe_path(item['path'])
                            if name in NAMES:
                                dst = stage/name; dst.parent.mkdir(parents=True, exist_ok=True)
                                shutil.copyfile(source/'Payload'/name, dst)
                                p.file_ok(dst, d['files'][name])
                                dst.chmod(0o644)
                            # Unchanged files retain their original immutable URLs.
                        for folder in (stage, *stage.rglob('*')):
                            if folder.is_dir(): folder.chmod(0o755)
                        os.rename(stage, destination)
                    finally:
                        if stage.exists(): shutil.rmtree(stage)
                verify_release_directory(destination)
                verify_files(root, m)
                check_files(m)
                if backup.exists():
                    for name, data in (('stable.json',current), ('published.json',expected)):
                        p.no_links(backup/name)
                        if (backup/name).read_bytes() != data:
                            raise RuntimeError('Existing backup does not match this publication')
                else:
                    pending = Path(tempfile.mkdtemp(prefix='.gu3-backup-', dir=state))
                    try:
                        p.atomic(pending/'stable.json', current)
                        p.atomic(pending/'published.json', expected)
                        os.rename(pending, backup)
                    finally:
                        if pending.exists(): shutil.rmtree(pending)
                try:
                    p.atomic(root/'stable.json', expected)
                    check_pointer(expected)
                    if p.sha(root/'Shadowrun-Launcher-Setup.exe') != setup_before or (root/'launcher-current.txt').read_bytes() != pointer_before:
                        raise RuntimeError('Launcher files unexpectedly changed')
                except Exception:
                    p.atomic(root/'stable.json', current)
                    raise
                result = {'phase':'published', 'version':m['version'], 'backup':str(backup),
                          'changed_files':sorted(NAMES), 'existing_config_preserved':True}
        result.update({'kind':'game', 'vps':p.HOST['ip'], 'launcher_unchanged':True,
                       'services_restarted':False, 'nginx_changed':False, 'time':time.time()})
        p.atomic(state/('gu3-'+action+'-status.json'), encode(result))
        print(json.dumps(result, indent=2), flush=True)
        return result

if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('Run as root on the download VPS')
    if len(sys.argv) != 2:
        raise SystemExit('Usage: publish_patch.py publish|rollback|preflight')
    execute(sys.argv[1])
