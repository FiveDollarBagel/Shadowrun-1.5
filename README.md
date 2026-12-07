# Shadowrun 1.5

This is the implementation and release history of the Shadowrun (2007 PC) community update through **game 1.5.1.0** and **launcher 1.0.1**. It is written for developers porting the changes to a decompiled engine and operators moving the online services.

| What do you need? | Start here |
| --- | --- |
| What shipped and when? | [Game and launcher changelog](CHANGELOG.md), [file-by-file release history](catalog/releases.json), [reversible client source history](catalog/client-history.json) |
| What changed from the PC game? | [Game systems, original assets and build instructions](docs/game.md), [launch manifest](catalog/launch-files.json), [current manifest](catalog/current-files.json) |
| Where does a feature belong in the decompilation? | [Porting map](docs/porting.md), [source provenance and hashes](catalog/source-files.json) |
| How do players install, sign in and update? | [Launcher, installer and authentication](docs/launcher.md) |
| How do queues, results, ratings and website feeds work? | [Ranked and website](docs/ranked.md) |
| How do we move both VPS roles? | [Migration runbook](ops/migration/README.md), [configuration map](docs/configuration.md), [capture and staging tool](ops/migration/migrate.py) |
| What has been verified? | [Verification and outstanding evidence](docs/verification.md) |

The three native trees have different deployment targets. The latest player is 1.5.1.0. The most recent packaged public-server DLL is from 1.5.0.09 and the ranked-server DLL from 1.5.0.10. Ranked Python services have independent updates after those DLLs.

The repository holds source, specifications and release fingerprints. Retail media, launcher artwork and live service state are external inputs. Deployment examples use documentation addresses and reserved example domains. A private operator overlay supplies the real values.
