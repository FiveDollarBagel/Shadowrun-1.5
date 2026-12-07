# Configure a replacement deployment

Keep the deployment overlay in a private location outside this repository. The following surfaces originally shared operator-supplied values. Update both ends of each connection before the cutover.

| Value | Where it is consumed | Check |
| --- | --- | --- |
| Advertised directory address | Directory service `--public-ip`; client `[ShadowrunOnline] DirectoryIP` in `shadowrun_online.ini`; role-specific defaults in `xlive_generated.c`. | Search the server browser from a different network and connect directly, then exercise relay. |
| Auth origin and admission secret | Auth nginx vhost, OAuth callback, auth-service environment, launcher config and client account integration. Dedicated processes read the same admission key as the auth service. | Start browser login and redeem a short-lived game credential. Test open, password-protected and reserved servers using the matching proof flow. |
| Guild and application setup | Discord OAuth app/guild and secret in the auth-service environment. Bot token in systemd credentials. Channel and role mappings in private bot configuration. Rich Presence uses a separate launcher constant. | An eligible player can sign in and join a queue. Test blocked nonmembers, voice permission checks and cleanup. |
| Publishing origin and channel | `launcher/Tools/hosting.json`, `services/player-publisher/hosting.json`, launcher manifest URL and setup archive, web publisher and nginx stable URLs. | Compare public HTTPS version/payload digests with the intended release and run a new install on a spare client. |
| Website feed transport and IDs | Game-side `services/webfeed/publish.py`, restricted web receive account, pinned host key, persisted HMAC key and state. | Compare old projected player IDs, both schema versions and matching generation. |

In the sanitized tree, `192.0.2.10` denotes the game VPS and `192.0.2.20` the downloads VPS. `downloads.example.invalid`, `auth.example.invalid`, `community.example.invalid` and `private-channel` are placeholders. Search the role source and build scripts for each value when preparing an isolated deployment. Render the placeholders consistently in the working copy; several native release constants require a rebuild. Keep the local deployment values out of patches, generated archives and Git history.

[Historical HTTPS migration utility](../ops/reference/auth/migrate_https.py) · [Role migration procedure](../ops/migration/README.md)
