# Move the two VPS roles

The game VPS owns identity, discovery, live games, queues and Elo. The downloads VPS serves the launcher, game manifests, immutable release files and website JSON. Both have private state. The migration tool captures the installed software, application state and service definitions **on the operator's machines**. Its archives belong in private backup storage.

| Host and service | Inputs and durable state to carry | Destination check |
| --- | --- | --- |
| Game · HTTPS authentication | `/opt/shadowrun-auth-a1`, `/etc/shadowrun-auth-a1.env`, `/etc/shadowrun-admission.env`, `/var/lib/shadowrun-auth-a1`, auth nginx vhost and TLS. Preserve `AUTH_SESSION_KEY`, `AUTH_SESSION_STORE`, the companion game-account file and the matching dedicated admission key. | HTTPS health, OAuth callback and guild membership, returning game identity, join and lease release. |
| Game · directory and UDP relay | Python service and protocol modules under `/opt/shadowrun-re` in the reference deployment. Carry installed unit, CLI arguments and any local overrides. Directory/relay uses UDP 3075 in the reference configuration. | A test host registers, appears once in search, accepts direct and relayed guests and expires after shutdown. |
| Game · public dedicated | `/opt/shadowrun-dedicated/game`, launch script, dedicated config, `/home/shadowrun/.wine-shadowrun`, systemd service and overrides. The public capacity kit edits two copies of DedicatedServer.ini. Retain the selected profile and display setup. | Start under the service user, search, join, ready, finish a map and return to lobby. Check advertised and actual slot counts. |
| Game · ranked worker and Discord bot | `/opt/shadowrun-ranked-live` Source/payload, ranked template under `/opt/shadowrun-ri3-test`, ranked virtual environments, private Discord config, bot credential, slot and map configuration, queue, delivery, request/response spools, match evidence and both Elo databases under `/var/lib/shadowrun*`. Preserve SQLite sidecars when present. | Old account links and balances match, both workers healthy, paused queue survives restart, test roles can send a ready check and create/clean voice channels. |
| Game · feed projection | `/opt/shadowrun-ranked-webfeed`, `/var/lib/shadowrun-ranked-webfeed`, retained race and match evidence, publishing identity, known-host pins and identifier derivation key. | Existing public identifiers stay stable, the split-feed worker runs, the two remote revisions agree. |
| Web · launcher and player feeds | `/srv/shadowrun-test-downloads/public`, scoped incoming directories, `/var/lib/shadowrun-pkg5` and version-specific rollback state, nginx vhosts, production aliases and certificate renewal. Preserve unchanged assets referenced by old manifests. | Fetch the public setup and stable manifest over HTTPS. Verify referenced payload sizes and hashes from an external client. |
| Web · ranked receiver | Installed receiver under `/opt/shadowrun-ranked-webfeed`, restricted account and its forced command at `/var/lib/shadowrun-webfeed-inbox/.ssh/authorized_keys`, generation directories and links at `/srv/shadowrun-test-downloads/public/ranked/v1`. | Both JSON files return 200, match schema and revision, and a normal new generation is accepted with host-key checking enabled. |

## 1. Inventory and provision

Run inventory separately on each old host. The tool selects paths that exist and accepts explicit extra paths. Record the effective configuration privately. Template names and paths can change between deployments.

```sh
python3 migrate.py inventory game
python3 migrate.py inventory web
systemctl list-unit-files 'shadowrun*'
systemctl list-timers --all
systemctl cat shadowrun-ranked-bot shadowrun-ranked-worker
```

Review each installed unit's `ExecStart`, working directory, user/group, configuration, credentials, state and drop-ins. Compare with the inventory. Review `nginx -T` **privately** for actual document roots, default-vhost aliases and included files. Add paths outside the default globs using repeated `--include 'relative/path'` on both the inventory and capture commands. Resolve vhost symlinks and include their real targets. Inspect service-account homes and the paths of TLS/ACME, firewall, systemd, journal limits and scheduled maintenance files. Plan separately for DNS, provider firewall policy, OAuth allowed redirects and Discord application settings. These live outside the filesystem or can be shared with unrelated services.

Provision the replacement OS and dependencies before copying state. The documented game-host baseline is Ubuntu 24.04 LTS with Wine, 32-bit game support, Xvfb, Python, systemd, nginx and the installed auth runtime. On each old host record the output of `dpkg-query -W`, `dpkg --print-foreign-architectures`, Wine and Python versions, and the bot virtual environment's `pip freeze`. Match service UIDs/GIDs via `getent`. Rebuild virtual environments if their interpreter path changed. Set up the web receiver's restricted service account and nginx/TLS on the downloads host. The historical unit templates and maintenance code are under [ops/reference](../reference).

## 2. Quiesce and capture

1. Use Discord `/pause-queue`. Let every ready check, active game and complete series finish. Wait for pending results, Elo writes, restricted feed uploads, public players and publisher jobs to finish. Record the last awarded match, each ladder's counts and balances, cutover markers, and both feed revisions privately.
2. Stop the relevant app services **and timers** on the old hosts. Record their previous enable states. Stop other processes capable of writing the selected files, including manual publisher jobs. Prevent new logins, incoming publications and automated jobs while the snapshot is being taken.
3. As root on the game VPS, run the capture below with the same extra paths as inventory. On the web VPS repeat it with `web` and a separate archive. Choose a backup directory outside all selected trees. The tool refuses active `shadowrun*` units on a real root and refuses to overwrite an existing archive.

```sh
sudo python3 migrate.py capture game --quiesced --output /private-backup/game.tar.gz
sudo python3 migrate.py capture web --quiesced --output /private-backup/web.tar.gz
```

The tool uses GNU tar, numeric ownership, permissions, ACLs, extended attributes, symlinks and sparse file handling. It prints a SHA-256 digest. The archive is mode 0600 and **unencrypted**. Move it over a private encrypted channel, store it encrypted and transfer the expected digest through a trusted channel. Use Python 3.11+ and GNU tar with ACL/xattr support. The tool does not import credentials into the repository.

## 3. Stage and rehearse

On each destination, verify and extract **your own snapshot** to a new staging directory. Restore as root to preserve owners and special metadata.

```sh
sudo python3 migrate.py stage /private-backup/game.tar.gz "$GAME_SNAPSHOT_SHA256" /private-stage/game
sudo rsync -aHAXn --numeric-ids /private-stage/game/ /
```

Use the web archive and a distinct stage on the downloads VPS. Review the dry-run file by file. Absolute symlinks in a Wine prefix or system configuration can point outside the stage; inspect links with `readlink`. Never run staged services or traverse such links for edits until their targets have been reviewed. On the **new host only**, install the reviewed paths with their intended owners and modes. Use a per-directory rsync for approved paths and leave deletion disabled. Reissue TLS certificates or restore their complete private renewal configuration with matching archive/links. Update the game-directory advertised endpoint, launcher origins, nginx server names, restricted feed host pin and role-specific kick-off scripts. Preserve signing material and ID keys that must continue validating existing state. Verify `nginx -t`, run `systemctl daemon-reload` and verify loaded units.

Keep the new deployment on a private test route first. Check SQLite `PRAGMA integrity_check` on the queue and both ledgers, compare the private readings from step 2 and check filesystem ownership. Start web serving/receiver, then game identity and directory, public game, ranked worker, bot **still paused**, then the feed publisher. Use a separate guild/account pair and disposable ledger copy for an end-to-end award rehearsal. Never let both hosts accept production awards or run the same Discord bot concurrently.

## 4. Cut over or roll back

Change the appropriate DNS/endpoint configuration, confirm external TLS and rerun every role check above. Verify that the public and ranked servers can coexist, a private host advertises the intended route, an existing account still sees its old rating, and both website documents advance together. Resume the Discord queue only after checks pass. Verify a controlled series advances past map one and a rated match produces exactly one receipt.

Keep the old hosts stopped and their snapshots intact through acceptance. If a problem appears **before any new writes**, stop the replacement writers, restore DNS/routes, restart the old roles and repeat the checks. If new logins, awards or publications have already been accepted, pause and capture both sides first. Reconcile new state and receipts before switching back. Restoring a stale snapshot could erase completed matches or create conflicting identities.
