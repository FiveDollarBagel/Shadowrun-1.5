# Discord ranked, Elo and website exports

## From a queue ticket to a result

1. The Discord bot links guild membership to the game account, records an eligible ticket and opens a ready check. Team games use 4v4 through 8v8. Duos have their own queue and rating ledger. The bot persists the queue and interactions so a process restart can recover the board. See `Source/hosted_bot.py`, `ranked_queues.py`, `queue_core.py` and `rq8_voice.py` under `services/ranked`.
2. The format, target size, map/mode and roster become an assignment. The worker hands it to a reserved game slot. The native server enforces roster, team and Ready state. The map pool excludes small variants for 5v5 and larger. From 6v6 upward it considers the full catalog before applying that exclusion. Duos use a small-map pool. See `Source/queue_maps.py`, `map_catalog.py`, `host_worker.py` and `payload/lifecycle.py`.
3. Best of 3 uses a persistent server for its maps. A selected plan identifies maps and modes. On return to lobby the worker validates the prior leg and preserves Ready events received during that validation. A completed nonfinal leg advances the series. The second map win closes it and produces one ledger award. Map, assignment or roster disagreement takes the review path. [Series scorer](../services/ranked/Source/series_score.py) · [Server session](../services/ranked/payload/series_session.py)
4. The worker validates native results, receipts, match identity and terminal evidence. Bounded gaps and reconnects have explicit proof rules. An inconclusive result retains its review reason, including after administrative cancellation. The archived one-off recovery verifiers have their case pins removed and cannot replay a live case. Previously cancelled matches retain their historical Elo outcome. [Result receiver](../services/ranked/Source/live_bridge.py) · [Receipt inbox](../services/ranked/payload/result_inbox.py)
5. The match card includes a player cancel vote while cancellation is eligible. Each vote comes from the match roster, with a two-minute vote window. Two distinct players from each assigned team must agree. During the pre-assignment ready check, votes can be recorded and evaluated at team assignment. A final award or closed match removes eligibility. Worker-side serialization resolves a vote racing an award. The card is only the interaction surface. [Player votes](../services/ranked/Source/player_cancel.py) · [Worker cancellation](../services/ranked/Source/cancel_worker.py)

## Elo and the starter cutover

Team formats share `elo.sqlite3`. Duos use `elo-2v2.sqlite3`. Both source formulas use a team-average expected score with a 400-point scale and K=32. The within-team performance component uses contribution bonus (50%), kills (30%), and resurrects (20%). It is capped at four points and 25% of the magnitude of the base result. Read the format-specific implementation for missing-stat and verified-disconnect fallback. Check the invariant that deltas sum to zero before committing an award. [Team formula](../services/ranked/Source/live_formula.py) · [Duos formula](../services/ranked/Source/duos_formula.py)

The starter change established **1000 on both ladders for new unique IDs** and reset ten selected accounts once on each ladder. The account list is private. The cutover records the ledger sequence and prior balances and is replayed at that boundary. Old formula metadata can still describe the historical 1500 starting point. In a migration, carry **both databases and their cutover events** together. Importing a leaderboard, deleting the cutover, or rerunning the reset against a fresh ledger can change replay results. [Starter policy](../services/ranked/Source/starter_elo.py) · [Ledger selection](../services/ranked/Source/ranked_ladders.py)

## Independently deployed ranked changes

| Service update | Operational effect |
| --- | --- |
| Ranked baseline and server integration | Linked game accounts, queue and Ready interactions, voice recovery, slot reservations, isolated delivery, validated native result and an Elo ledger. |
| Rejoin and disconnect handling | Added receipt-backed review paths for terminal, early, mid-round and match-wide reconnects. Exact archived cases required original evidence. |
| Series, duos and dynamic queues | Added independent duos standings, variable team sizes, map-size rules and a single-server Best of 3 with one closing award. |
| Results and Bo3 follow-up | Improved autonomous resolution and transitions when the native evidence is sufficient. A held result can still need review. |
| Player cancellation | Added roster-only quorum, eligibility checks, pending votes during ready checks and terminal card cleanup. The catalog includes the R2 source. |
| Split feeds and race capture | Installed a read-side projection and restricted web receiver. Historical records were exported. Named races require observed evidence. |
| Starter 1000 | Operator verified the one-time update on both ladders and the new-ID policy. |

## Website interface

Consumers read `/ranked/v1/leaderboard.json` for current ratings and aggregate player stats, and `/ranked/v1/matches.json` for historical records, including awarded and unawarded matches. Compare the two documents' `revision` and `updatedAt` if a page combines them. A reader can fetch across two generations even though the receiver switches its current directory atomically.

The ranked host reads both Elo ledgers, the queue, award receipts, retained reports and available race observations. Race evidence attaches to a player **on a map**, and multiple races can be represented. A historical record without reliable named evidence keeps an empty or unknown race. The first verified split-feed publication included historical matches and had zero player-map records with named evidence. The website must handle that case. The public schema uses projected identifiers. Never copy a production feed into a Git fixture. [Projection and schema](../services/webfeed/projection.py) · [Race sampler](../services/webfeed/race_capture.py) · [Generation upload and receive](../services/webfeed/publish.py)
