# Shadowrun 1.5

Shadowrun 1.5 brings the 2007 PC game back online. You can host a private match, find a public server, or join a ranked game through Discord. This repository documents the community releases through **game 1.5.1.0** and **launcher 1.0.1**, with the source and release history for anyone porting the work to a decompiled game.

[Game changes](#what-changed-from-the-pc-game) · [Ranked and Elo](#discord-ranked-and-elo) · [Launcher and installer](#launcher-and-installer) · [VPS and relay setup](#how-the-vps-and-dedicated-servers-work) · [Developer reference](#developer-reference)

## What changed from the PC game?

### Finding, hosting and joining a game

- **Online multiplayer works without Games for Windows Live.** Sign in through the launcher with Discord. The game gets a persistent player ID and a profile for that account.
- **Multiplayer has a new front menu.** The main menu groups Multiplayer, Solo Match, Training, Settings and Credits. Under Multiplayer, choose Server Browser, Host Match, System Link or Local. The obsolete LIVE Guide button was removed.
- **The server browser shows community games.** Search All combines the old tabs and lets you search by name. Listings can show the map, game type, player slots and password protection. Known HD UI installations can find compatible games.
- **Players can host named, password-protected matches.** The default name uses the host's name followed by “- Private Match”. Hosts can set a password and show or hide it while typing. Guests enter the password when joining.
- **Connections try a direct route first.** Players on the same network can connect locally. Internet players can use the UDP relay when a direct connection fails. Fixes cover private-host registration, packets arriving from the wrong sender address and reusing a connection after leaving a server.
- **Joining is faster and more reliable.** Private lobbies connect more quickly. Joining a match already in progress works better at high frame rates. A failed join returns you to the multiplayer browser, and you can join a second ranked lobby in the same game session.
- **Private hosts adjust to the number of guests.** Small matches with one to four guests get steadier updates, including over relay. Larger lobbies, including 4v4 and 8v8, can raise their bandwidth allowance as players join and slow down when the connection gets congested.
- **Match Info shows who is in the game and how they are connected.** Open it in a lobby or match to see the map, teams, roster, each player's ping and connection type to the host. Ping refreshes once a second. The panel uses the lobby colours, and its Back button fits on screen.
- **Player Info is available from the roster.** It shows team, race, ping, connection and player ID, with a Copy Player ID action. The old LIVE Mute entry is disabled.

### Keyboard, mouse, HUD and chat

- **Mouse and keyboard get a 13-slot ability bar.** It covers Teleport, Gust, Strangle, Smoke, Tree of Life, Resurrect, Summon, Wired Reflexes, Glider, Enhanced Vision, Smartlink, Anti-Magic Generators and grenades. The controller retains its radial interface.
- **Abilities have remappable shortcuts.** Quick-cast an ability with its bound key. Use the Equip Ability modifier with Smoke, Wired Reflexes, Glider, Enhanced Vision or Smartlink to change equipment. The bar shows your actual key or mouse-button bindings, equipped state, Essence costs and grenade or generator counts.
- **Fresh keyboard profiles use clearer defaults.** Summon is on the number-row **6**, **G** throws a grenade and **Y** drops a weapon. Throwing a grenade no longer drops your gun. Existing custom bindings carry forward.
- **The HUD shows spendable cash** below the weapon display. Raku’s **HD UI Elements** supplies sharper menus, scoreboard text, race icons, weapon scopes, shop artwork and HUD graphics. The community update integrates that artwork with the new controls. The Training dialog was repositioned, and compression artifacts were cleaned up on the Health and Essence bars across all HUD layouts.
- **Text chat works in the lobby and during play.** Press **Enter** to type or read the scrollable session history. You can send to everyone or just your team, select text with Ctrl+A and return to play after typing. Recent messages fade out of the HUD. Lobby messages use white, and in-match messages use RNA and Lineage colours. Delivery recovers after interruptions.

### Display, movement, weapons and abilities

- **Players can choose DXVK or native Direct3D 9.** The launcher ships DXVK 2.7.1 and offers an FPS counter and frame cap. With DXVK off, the game includes a native shader fix for the pink screen seen on affected PCs. [Renderer settings, pink-screen fix and Raku’s HD UI](docs/graphics.md)
- **Field of view is adjustable from 85° to 120°.** Widening it also widens first-person arms and weapons. Teleport keeps its original effect, and the katana keeps its third-person view.
- **Fullscreen respects the monitor's active refresh rate.** VSync follows the display refresh when the machine can keep up. This corrects the old 30 FPS lock. Fullscreen and windowed play are supported, with an optional FPS cap in the launcher.
- **Bloom has its own switch** under Video → Advanced, between Anti-Aliasing and Vertical Sync. The resource loader supports the community UI assets. Regular intro movies can be skipped, and Credits keeps its own playback controls.
- **High frame rates no longer slow automatic fire in the affected minigun and SMG cases.** Moving jumps register more reliably. Turning animations resist jitter at very high frame rates.
- **Gust applies a more consistent push at high frame rates.** A body no longer resists a push because the player was crouching when they died.
- **Dropped weapons handle walls, ledges and nearby items more reliably.** Placement checks the path and landing space, and a dropped weapon has time to settle. Weapon purchase and slot handling also guard against crashes from an empty or invalid slot. Falling out of the world clears equipment that could incorrectly carry over.
- **Tree of Life seeds wait for ground contact in player-hosted games.** Gust can move a seed while it is airborne. A seed rolling slowly down a supported slope can now sprout sooner.
- **Dwarfs regenerate 0.30 Essence pip per second**, or 0.20 with Smoke equipped but inactive. Smoke upkeep also applies through the last half pip.
- **Rapid weapon events carry over to the next network update** when too many arrive at once. Match reports now record Tree casts, round-end shot totals, guest scoreboard samples and server observations for Tree, Strangle and Summon. Old player trace files are cleaned up at startup. Intermittent missing shots and ability effects remained under investigation.
- **Lingering death audio has a recovery path** after resurrection, respawn and the start of another round. The 1.5.1.0 fix also handles revives that give the player a replacement body. It passed the recorded test cases. Live confirmation of the intermittent sound issue is still outstanding.

### Private match rules and timers

The host can edit **21 settings** in one Host Options screen. Click a number and type its replacement. **Restore to Default** resets the draft, and **Apply** saves it in the current lobby. The settings apply to players who join that room. Guests can see them under **Match Info → Match Rules**.

| What the host can change | Individual settings |
| --- | --- |
| Round length | Regulation timer, from 1 to 60 minutes |
| Race health | Elf HP, Dwarf HP, Human HP, Troll HP |
| Weapon damage | Pistol, SMG, rifle, shotgun, minigun, sniper rifle and rocket impact, each in HP |
| Movement and combat | Player damage, ground speed, maximum air speed and accuracy, each as a percentage |
| Rule switches | Multi-attacker damage protection, Mega Damage, Infinite Ammo, Unlimited Essence and Unlimited Money |

- **Attrition, Extraction and Raid default to four minutes.** Version 1.5.0.07 briefly shortened them to two minutes. Version 1.5.0.08 restored four minutes and added the custom timer. Raid sudden death lasts one minute.
- **Private guests keep the host's timer when the map starts.** In an affected five-minute round, the host could see 0:54 while a guest saw −0:06. The HUD and scoreboard now stop at zero while waiting for the host to advance the round.
- **Rule changes reach guests already in the lobby.** Unlimited Essence also covers the cost when an ability is used.

### Training and profiles

- **All six guided Training chapters support keyboard and mouse assignment.** Tap **Equip Ability** (default **Alt**), point at an ability and press **1**, **2** or **3**. The lesson recognizes the assignment and the subsequent cast. This includes Chapter 2's Tree of Life and Resurrect lesson.
- **Ability hotkeys also work in Training bot matches.** Teleport and Glider prompts show your assigned keys. Finishing the final round of a Training bot match no longer triggers the reported crash.
- **The training reminder remembers Ignore after restarting.** The profile save area was enlarged to fix an overflow. Previously affected players may need to choose Ignore once more.

## Discord ranked and Elo

- **Two ladders track competitive play.** Duos has its own 2v2 queue and rating. The team queue supports 4v4, 5v5, 6v6, 7v7 and 8v8. The bot links game accounts, balances teams, runs ready checks, manages team voice channels and reserves a server for the assigned roster. The queue board can recover after a bot restart.
- **The map pool scales with team size.** Duos uses small maps. Matches of 5v5 or larger exclude small variants. At 6v6 and up, the pool draws from the full map and mode catalog with that exclusion. Full and small variants count as the same map family for recent-map preference and series selection.
- **Ranked supports Best of 1 and Best of 3.** A series starts on its assigned first map. Players stay on the same server between maps and ready up for each one. Ready presses made while the previous result is being checked carry forward. The first team to win two maps wins the series and receives one series result.
- **More completed matches resolve automatically.** Results are checked against the roster, map, mode, assignment and scoreboard. The worker handles large reports, short gaps supported by matching evidence, reconnects and a decisive Raid score in sudden death. An inconclusive match keeps its reason for review, even if it is later cancelled.
- **Players can vote to cancel from the match card.** Two distinct players from **each team** must agree within two minutes. Only rostered players can vote. Early votes can be counted once teams are assigned. The button disappears when Elo is awarded or the match closes. Previously cancelled matches keep their original Elo outcome.
- **New player IDs start at 1,000 Elo on both ladders.** Ten existing accounts were reset once on each ladder when that policy went live. The match result and the teams' average ratings determine the base change. Contribution bonus, kills and resurrects can adjust a player's share by up to four points, capped at 25% of the base change.
- **The website gets two JSON feeds.** `leaderboard.json` holds current Elo and aggregate player statistics. `matches.json` holds historical results, including unawarded and cancelled matches. Race is recorded per player and map when observed. Older games without race evidence show an unknown race.

[Ranked formats, Elo formula and website feed specifications](docs/ranked.md)

## Launcher and installer

- **Windows setup installs and removes the launcher** in the chosen location and verifies its packaged files. The launcher can install, update, repair and start the game, open the game folder and update itself separately.
- **Discord sign-in uses the browser.** Community membership is checked, returning players keep their game identity, and dedicated servers check admission when players join. The launcher includes a community panel and Discord Rich Presence.
- **Graphics settings are available in the launcher.** Players can toggle DXVK, show an FPS counter and set an optional frame-rate limit. The launcher saves the limit in the game configuration and preserves it through updates. Launcher 1.0 removed button hover tooltips. Version 1.0.1 fixed the download-size estimate on install and update screens.

[Launcher, installer and sign-in source](docs/launcher.md)

## How the VPS and dedicated servers work

**The game VPS** handles sign-in, the public server browser, the UDP relay, public matches and reserved ranked matches. The directory and relay run in Python on Linux. The game simulation runs the Windows dedicated executable under 32-bit Wine with a virtual display. The public server stays up between matches. Ranked gets separate Wine instances with their own rosters, ports and results.

**The downloads VPS** serves the launcher, game updates and the two ranked website feeds over HTTPS. The game VPS sends a matched pair of leaderboard and match-history files after building them from the ranked records.

[Full VPS setup, relay behaviour and associated files](docs/vps.md) · [Move both servers to new hosts](ops/migration/README.md)

## Developer reference

| What are you looking for? | Start here |
| --- | --- |
| Every published game and launcher update, in order | [Changelog](CHANGELOG.md), [file changes per release](catalog/releases.json), [reversible client source history](catalog/client-history.json) |
| A comparison with your installed retail copy | [Retail comparison and build instructions](docs/game.md), [launch manifest](catalog/launch-files.json), [current manifest](catalog/current-files.json) |
| Where a change belongs in the decompiled game | [Porting map](docs/porting.md), [source files and hashes](catalog/source-files.json) |
| Hosting, recovery and migration | [VPS setup and source map](docs/vps.md), [deployment configuration](docs/configuration.md), [migration runbook](ops/migration/README.md) |
| What was tested and what still needs live play | [Verification record](docs/verification.md) |

The latest player build is 1.5.1.0. The latest packaged public-server DLL is from 1.5.0.09 and the ranked-server DLL is from 1.5.0.10. The ranked services also receive independent updates. The retail media, launcher artwork and private deployment state are external inputs. A complete byte-for-byte comparison with the original disc still needs a verified clean installation.
