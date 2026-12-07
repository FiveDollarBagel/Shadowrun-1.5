#!/usr/bin/env python3
"""A3: move the existing A2 service behind the existing HTTPS auth site.

Never replaces a game/auth binary, rotates a key, resets accounts, or restarts
the public dedicated server. Root-only backups contain private configuration.
"""
from dataclasses import dataclass
from pathlib import Path
import argparse
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.request

ORIGIN = "https://auth.example.invalid"
DOMAIN = "auth.example.invalid"
AUTH_SERVICE = "shadowrun-auth-a1.service"
ENV = Path("/etc/shadowrun-auth-a1.env")
SITE = Path("/etc/nginx/sites-available/shadowrun-auth")
ENABLED = Path("/etc/nginx/sites-enabled/shadowrun-auth")
AUTH = Path("/opt/shadowrun-auth-a1/Shadowrun.Auth")
AUTH_HASH = "6b66d248c7506dffc45f81c7d19a1ca2f4f467462cbd055959aecfdba1e7f5f3"
KEY = Path("/etc/shadowrun-admission.env")
STORE = Path("/var/lib/shadowrun-auth-a1/sessions.dat")
BACKUPS = Path("/var/backups/shadowrun-auth-a3")
LOCK = Path("/run/lock/shadowrun-auth-a3.lock")


class MigrationError(Exception):
    pass


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if result.returncode:
        # Do not echo service configuration or stderr that might contain values.
        raise MigrationError(f"Command failed: {' '.join(args[:3])} (exit {result.returncode}).")
    return result.stdout.strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise MigrationError(f"Expected a regular existing file: {path}")


def read_env(data):
    values = {}
    for line in data.decode().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"([A-Z_][A-Z_0-9]*)=(.*)", line)
        if not match or match[1] in values:
            raise MigrationError("Auth environment has an unfamiliar format or duplicate keys. No values printed.")
        values[match[1]] = match[2]
    return values


def update_env(data):
    values = read_env(data)
    if values.get("AUTH_ORIGIN") not in ("http://127.0.0.1:8787", ORIGIN):
        raise MigrationError("Unexpected existing AUTH_ORIGIN; no changes made.")
    if values.get("AUTH_LISTEN_PORT") != "8788" or values.get("AUTH_SESSION_STORE") != str(STORE):
        raise MigrationError("Unexpected A2 listening port or account-store path; no changes made.")
    for key in ("AUTH_SESSION_KEY", "DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET", "DISCORD_GUILD_ID"):
        if not values.get(key):
            raise MigrationError("Existing A2 configuration is incomplete. No secrets printed or generated.")
    if values.get("AUTH_DEV_LOOPBACK") not in ("0", "1"):
        raise MigrationError("Unexpected loopback setting; no changes made.")
    changed = data.decode()
    for key, value in (("AUTH_ORIGIN", ORIGIN), ("AUTH_DEV_LOOPBACK", "0")):
        changed, count = re.subn(r"(?m)^" + key + r"=[^\r\n]*", key + "=" + value, changed)
        if count != 1:
            raise MigrationError("Auth environment update was ambiguous.")
    after = read_env(changed.encode())
    for key in values:
        if key not in ("AUTH_ORIGIN", "AUTH_DEV_LOOPBACK") and after[key] != values[key]:
            raise MigrationError("Unexpected configuration change refused.")
    return changed.encode(), values


@dataclass
class Node:
    words: list
    start: int
    end: int
    children: object = None


def tokens(text):
    """Small conservative nginx lexer. Preserve spans; never reserialize secrets."""
    out, i = [], 0
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        if text[i] == "#":
            i = text.find("\n", i)
            if i == -1:
                break
            continue
        begin = i
        if text[i] in "{};":
            out.append((text[i], i, i + 1)); i += 1
            continue
        if text[i] in "\"'":
            quote = text[i]; i += 1; value = ""
            while i < len(text) and text[i] != quote:
                if text[i] == "\\":
                    i += 1
                    if i == len(text):
                        raise MigrationError("Unterminated nginx escape.")
                value += text[i]; i += 1
            if i == len(text):
                raise MigrationError("Unterminated nginx quote.")
            i += 1
        else:
            while i < len(text) and not text[i].isspace() and text[i] not in "{};#":
                if text[i] in "\\\"'":
                    raise MigrationError("Unfamiliar nginx token; refusing a guessed edit.")
                i += 1
            value = text[begin:i]
        out.append((value, begin, i))
    return out


def parse_nginx(text):
    ts, pos = tokens(text), 0
    def level(nested=False):
        nonlocal pos
        nodes = []
        while pos < len(ts):
            if ts[pos][0] == "}":
                if not nested:
                    raise MigrationError("Unexpected nginx closing brace.")
                end = ts[pos][2]; pos += 1
                return nodes, end
            start = ts[pos][1]; words = []
            while pos < len(ts) and ts[pos][0] not in "{};":
                words.append(ts[pos][0]); pos += 1
            if not words or pos == len(ts):
                raise MigrationError("Incomplete nginx directive.")
            value, begin, end = ts[pos]; pos += 1
            if value == ";":
                nodes.append(Node(words, start, end))
            elif value == "{":
                children, end = level(True)
                nodes.append(Node(words, start, end, children))
            else:
                raise MigrationError("Unexpected nginx directive boundary.")
        if nested:
            raise MigrationError("Unclosed nginx block.")
        return nodes, len(text)
    return level()[0]


def update_site(data):
    text = data.decode(); tree = parse_nginx(text)
    proxies = []
    def visit(nodes, parents):
        for node in nodes:
            if node.words[0] == "proxy_pass":
                proxies.append((node, parents))
            if node.children is not None:
                visit(node.children, parents + [node])
    visit(tree, [])
    if len(proxies) != 1:
        raise MigrationError("Expected exactly one auth proxy_pass in the existing site; refusing a broad rewrite.")
    proxy, parents = proxies[0]
    if len(parents) != 2 or parents[0].words != ["server"] or parents[1].words != ["location", "/"]:
        raise MigrationError("Expected the auth proxy inside server > location /.")
    server, location = parents
    directives = [n.words for n in server.children if n.children is None]
    if ["server_name", DOMAIN] not in directives or not any(d[0] == "listen" and "443" in d[1] and "ssl" in d for d in directives):
        raise MigrationError("The expected HTTPS auth server block was not found.")
    if proxy.words not in (["proxy_pass", "http://127.0.0.1:8787"], ["proxy_pass", "http://127.0.0.1:8788"]):
        raise MigrationError("Existing auth upstream is not the expected old/new loopback port.")
    children = location.children
    if any(n.children is not None or n.words[0] in ("include", "rewrite", "return", "proxy_cache", "proxy_store") for n in children):
        raise MigrationError("Auth proxy has additional routing/caching rules that require review.")
    desired_headers = {"Host": "$host", "X-Forwarded-Proto": "$scheme", "X-Forwarded-For": "$remote_addr"}
    # A fixed https value is also valid when every listener in THIS server
    # block terminates TLS. Never accept it in a mixed HTTP/HTTPS block.
    listeners = [d for d in directives if d[0] == "listen"]
    tls_only = bool(listeners) and all("ssl" in d[1:] for d in listeners)
    additions = []
    for key, value in desired_headers.items():
        found = [n for n in children if len(n.words) >= 2 and n.words[0] == "proxy_set_header" and n.words[1].lower() == key.lower()]
        allowed = {value}
        if key == "X-Forwarded-Proto" and tls_only:
            allowed.add("https")
        if key == "Host":
            allowed.add("$http_host")
        if key == "X-Forwarded-For":
            allowed.add("$proxy_add_x_forwarded_for")
        if len(found) > 1 or (found and (len(found[0].words) != 3 or found[0].words[2] not in allowed)):
            raise MigrationError(f"Unexpected {key} proxy setting; no changes made.")
        if not found:
            additions.append(f"proxy_set_header {key} {value};")
    logs = [n for n in children if n.words[0] == "access_log"]
    edits = [(proxy.start, proxy.end, "proxy_pass http://127.0.0.1:8788;")]
    if not (len(logs) == 1 and logs[0].words == ["access_log", "off"]):
        edits.extend((n.start, n.end, "") for n in logs)
        additions.append("access_log off;")
    if additions:
        line_start = text.rfind("\n", 0, proxy.start) + 1
        indent = text[line_start:proxy.start]
        if not indent.isspace():
            indent = "        "
        edits[0] = (proxy.start, proxy.end, ("\n" + indent).join(additions + [edits[0][2]]))
    for start, end, replacement in sorted(edits, reverse=True):
        text = text[:start] + replacement + text[end:]
    parse_nginx(text)
    return text.encode()


def atomic_write(path, data):
    regular(path)
    info = path.stat()
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".a3-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode))
            os.fchown(out.fileno(), info.st_uid, info.st_gid)
            out.write(data); out.flush(); os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def valid_health(value):
    return isinstance(value, dict) and value.get("status") == "ok" and value.get("version") == "0.4.0-A2" and value.get("admission") is True


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def private_health(origin):
    headers = {"Host": DOMAIN if origin == ORIGIN else "127.0.0.1:8787"}
    if origin == ORIGIN:
        headers["X-Forwarded-Proto"] = "https"
    request = urllib.request.Request("http://127.0.0.1:8788/health", headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=3) as response:
        return json.loads(response.read(4096))


def tls_health(local=False):
    # Normal trusted-certificate validation and domain SNI, even on loopback.
    connection = http.client.HTTPSConnection(DOMAIN, timeout=8, context=ssl.create_default_context())
    try:
        if local:
            plain = socket.create_connection(("127.0.0.1", 443), timeout=8)
            try:
                connection.sock = ssl.create_default_context().wrap_socket(plain, server_hostname=DOMAIN)
            except Exception:
                plain.close(); raise
        connection.request("GET", "/health", headers={"Host": DOMAIN, "Cache-Control": "no-cache"})
        response = connection.getresponse()
        if response.status != 200:
            raise MigrationError(f"HTTPS health endpoint returned HTTP {response.status}.")
        return json.loads(response.read(4096))
    finally:
        connection.close()


def wait_private(origin):
    for attempt in range(15):
        try:
            if valid_health(private_health(origin)):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(1)
    raise MigrationError("A2 auth did not pass its private health check.")


def safe_error(error):
    # Only our own controlled messages may include detail. External exceptions
    # can include response bodies, URLs or configuration; report their type.
    return str(error) if isinstance(error, MigrationError) else type(error).__name__


def health_identity(value):
    if not isinstance(value, dict):
        return None
    return {key: value.get(key) for key in ("status", "version", "admission")}


def wait_tls(local, expected=None):
    label = "Local HTTPS" if local else "Public HTTPS"
    last = "no response"
    for attempt in range(15):
        try:
            value = tls_health(local=local)
            matches = (valid_health(value) if expected is None else
                       isinstance(value, dict) and all(value.get(k) == v for k, v in expected.items()))
            if matches:
                return
            last = "health response did not match the expected service"
        except (OSError, ValueError, http.client.HTTPException, MigrationError) as error:
            last = safe_error(error)
        if attempt == 0:
            print(f"{label}: waiting for the expected route to become healthy...", flush=True)
        if attempt < 14:
            time.sleep(1)
    raise MigrationError(f"{label} failed after 15 checks: {last}.")


def check_https():
    wait_tls(local=True)
    wait_tls(local=False)


def preflight():
    for path in (ENV, SITE, AUTH, KEY, STORE, Path(str(STORE) + ".games.json")):
        regular(path)
    if ENABLED.resolve() != SITE.resolve():
        raise MigrationError("The enabled auth site does not resolve to the expected existing site file.")
    if sha(AUTH.read_bytes()) != AUTH_HASH:
        raise MigrationError("Installed auth executable is not the accepted A2 build. No binaries replaced.")
    if run("systemctl", "is-active", AUTH_SERVICE) != "active" or run("systemctl", "is-active", "nginx.service") != "active":
        raise MigrationError("A2 auth and nginx must already be active.")
    files = run("systemctl", "show", AUTH_SERVICE, "--property=EnvironmentFiles", "--value")
    if str(ENV) not in files or str(KEY) not in files:
        raise MigrationError("A2 auth does not use the expected environment and admission-key files.")
    before_env, before_site = ENV.read_bytes(), SITE.read_bytes()
    after_env, values = update_env(before_env)
    after_site = update_site(before_site)
    if not valid_health(private_health(values["AUTH_ORIGIN"])):
        raise MigrationError("Existing A2 auth health/admission check failed.")
    run("nginx", "-t")
    current_https = tls_health(local=True)
    if current_https.get("status") != "ok":
        raise MigrationError("Existing HTTPS site is not healthy; fix that before migration.")
    accounts = json.loads(Path(str(STORE) + ".games.json").read_bytes())["Accounts"]
    tags = {key: value["Tag"] for key, value in accounts.items()}
    return before_env, before_site, after_env, after_site, values["AUTH_ORIGIN"], sha(KEY.read_bytes()), tags, health_identity(current_https)


def backup_files(old_env, old_site, new_env, new_site, origin, old_health):
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    if BACKUPS.is_symlink() or BACKUPS.stat().st_uid != 0 or stat.S_IMODE(BACKUPS.stat().st_mode) & 0o077:
        raise MigrationError("Expected a private root-owned backup directory.")
    folder = Path(tempfile.mkdtemp(prefix="migration-", dir=BACKUPS))
    for name, data in (("auth.env", old_env), ("nginx.conf", old_site)):
        (folder / name).write_bytes(data); (folder / name).chmod(0o600)
    meta = {"schema": 1, "old_origin": origin, "old_https_health": old_health, "old_env_sha256": sha(old_env), "old_site_sha256": sha(old_site),
            "new_env_sha256": sha(new_env), "new_site_sha256": sha(new_site)}
    (folder / "receipt.json").write_text(json.dumps(meta, indent=2) + "\n")
    (folder / "receipt.json").chmod(0o600)
    return folder, meta


def restore(folder, meta):
    old_env, old_site = (folder / "auth.env").read_bytes(), (folder / "nginx.conf").read_bytes()
    for key, value in (("old_env_sha256", old_env), ("old_site_sha256", old_site)):
        if sha(value) != meta[key]:
            raise MigrationError("Rollback backup fingerprint mismatch; restore refused.")
    for file, key in ((ENV, "env"), (SITE, "site")):
        if sha(file.read_bytes()) not in (meta[f"old_{key}_sha256"], meta[f"new_{key}_sha256"]):
            raise MigrationError("Configuration changed since this migration; refusing to overwrite newer edits.")
    atomic_write(ENV, old_env); atomic_write(SITE, old_site)
    run("nginx", "-t")
    run("systemctl", "restart", AUTH_SERVICE)
    wait_private(meta["old_origin"])
    run("systemctl", "reload", "nginx.service")
    expected = meta.get("old_https_health")
    if expected is None:
        # Older A3/A3a backups do not record the original health identity.
        expected = {"status": "ok"}
    wait_tls(local=True, expected=expected)


def apply(check_only=False):
    old_env, old_site, new_env, new_site, origin, key_hash, tags, old_health = preflight()
    if old_env == new_env and old_site == new_site:
        check_https()
        print("A3 HTTPS routing is already configured and healthy. Nothing changed.")
        return
    print("Preflight passed: existing certificate/site and A2 auth are healthy.", flush=True)
    if check_only:
        print("Check only. Would change AUTH_ORIGIN/loopback mode and route this HTTPS site to port 8788.")
        return
    folder, receipt = backup_files(old_env, old_site, new_env, new_site, origin, old_health)
    print(f"Private configuration backup: {folder}", flush=True)
    try:
        atomic_write(SITE, new_site)
        run("nginx", "-t")
        atomic_write(ENV, new_env)
        print("Restarting only the auth service, then reloading nginx...", flush=True)
        run("systemctl", "restart", AUTH_SERVICE)
        wait_private(ORIGIN)
        run("systemctl", "reload", "nginx.service")
        check_https()
        if sha(KEY.read_bytes()) != key_hash:
            raise MigrationError("Admission key changed during migration; investigate before testing.")
        accounts = json.loads(Path(str(STORE) + ".games.json").read_bytes())["Accounts"]
        if any(user not in accounts or accounts[user]["Tag"] != tag for user, tag in tags.items()):
            raise MigrationError("Existing account IDs changed unexpectedly; investigate before testing.")
    except Exception as exc:
        print(f"Migration did not validate: {safe_error(exc)}", flush=True)
        print("Restoring the previous auth/proxy configuration...", flush=True)
        try:
            restore(folder, receipt)
        except Exception as rollback:
            raise MigrationError(f"Automatic rollback needs attention: {safe_error(rollback)} Original failure: {safe_error(exc)} Private backup: {folder}") from rollback
        cause = str(exc) if isinstance(exc, MigrationError) else type(exc).__name__
        raise MigrationError(f"Migration failed ({cause}); previous configuration restored. Backup: {folder}") from exc
    print("SUCCESS: https://auth.example.invalid/health reports 0.4.0-A2 with admission enabled.")
    print("Public dedicated server, directory/relay, account IDs, saved data and signing key were preserved.")
    print("No DNS, certificate, firewall, game binary or auth binary was changed.")
    print(f"Rollback command: python3 {Path(__file__).resolve()} rollback --backup {folder}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "apply", "rollback"))
    parser.add_argument("--backup", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise MigrationError("Run from the desktop's usual root SSH account on the VPS.")
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MigrationError("Another A3 migration is running.")
        if args.action == "rollback":
            folder = args.backup
            if not folder or folder.is_symlink() or folder.resolve().parent != BACKUPS.resolve() or folder.stat().st_uid != 0 or stat.S_IMODE(folder.stat().st_mode) & 0o077:
                raise MigrationError("Specify the private backup directory printed by this migration.")
            for name in ("auth.env", "nginx.conf", "receipt.json"):
                regular(folder / name)
            restore(folder, json.loads((folder / "receipt.json").read_text()))
            print("Previous auth/proxy configuration restored. Game services and account data were not changed.")
        else:
            apply(check_only=args.action == "check")
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never dump environment data, account records or tokens into the console.
        detail = str(error) if isinstance(error, MigrationError) else type(error).__name__
        raise SystemExit("A3 stopped: " + detail)
