# Published releases

Game and launcher versions advance independently. Read from the top to follow the public release sequence. The file lists below describe the player channel. Dedicated and ranked controller changes appear in their release notes.

## Game 1.5

- Official game 1.5 and launcher 1.0. The release reused the restored 1.7.2 test-channel game payload. The experimental lobby frame limiter was excluded. See docs/game.md for launch features.

- Restored online match discovery, player hosting, direct-first networking with relay fallback, and a Linux-hosted directory and dedicated-server path.
- Reworked multiplayer navigation, private host configuration and Match Info. Integrated HD menu and HUD resources, a mouse/keyboard ability bar, remappable bindings and in-game text chat.
- Added view and graphics options and frame-rate-sensitive gameplay fixes, including weapon cadence, jumping and Gust.
- Shipped a Windows launcher and installer with Discord sign-in, game update and repair, and a configurable FPS limit.

## Game 1.5.0.01

- Improved joining matches in progress at high framerates.
- Improved private-match lobby connection times.
- Corrected private-host relay registration.
- Match Info now shows everyone's ping and connection type to the match host.
- Ping values refresh once per second for easier reading.
- Moved the Match Info Back button inward to prevent clipping.

Player files changed: `xlive.dll`.

## Game 1.5.0.02

- Fixed the training reminder's ignore choice not staying saved after restarting on affected profiles.
- Increased profile save capacity to prevent the reproduced overflow.
- Retains all gameplay, joining, and match-info improvements from 1.5.0.01.
- Affected profiles may need to select Ignore once after installing the update.

Player files changed: `xlive.dll`.

## Game 1.5.0.03

- Improved network update pacing in small player-hosted private matches, including matches using relay connections.
- Corrected host bandwidth reporting so guests receive the appropriate network allowance while the improved small-match fallback is active.
- The improvement applies automatically when an updated player hosts.
- The host policy applies with one to four connected guests. Larger lobbies retained adaptive behavior in this release.

Player files changed: `xlive.dll`.

## Game 1.5.0.04

- In player-hosted matches, Tree of Life seeds now wait until they settle on the ground before sprouting. Gust can still knock a seed around while it is airborne.
- Private hosts can now adapt their bandwidth budget in larger matches, including 4v4 and 8v8. The host can raise its budget as players join and reduce its sending rate when the connection gets congested.

Player files changed: `xlive.dll`.

## Game 1.5.0.05

- Fixed a crash when a training bot match ended after the final round.
- Mouse and keyboard ability hotkeys now work in guided training and training bot matches, including Teleport and Glider.
- Tutorial prompts for Teleport and Glider show the player's assigned key.
- Summon now defaults to 6 on the number row. Custom bindings are respected.
- On fresh mouse and keyboard profiles, G throws a grenade and Y drops your weapon. Throwing a grenade with G no longer also drops the weapon.
- Addressed death ambience that could keep playing after resurrection or into the next round.

Player files changed: `xlive.dll`.

## Game 1.5.0.06

- The FOV slider now widens first-person arms and weapons as you turn it up. Teleport keeps its original effect, and the katana keeps its third-person view.
- Added a Bloom toggle in Video > Advanced, between Anti-Aliasing and Vertical Sync.
- Fixed VSync forcing 30 FPS. It now follows the display refresh rate when the system can keep up.
- Tree of Life seeds sprout sooner when rolling slowly on a slope. Fast-moving and airborne seeds still need to settle.

Player files changed: `dxvk.conf`, `xlive.dll`.

## Game 1.5.0.07

- Cleaned up compression artifacts on the Health and Essence bars across all HUD layouts.
- Increased Dwarf Essence regeneration to 0.30 pip per second, or 0.20 with Smoke equipped and inactive.
- Shortened regulation rounds from four minutes to two in Attrition, Extraction, and Raid.
- Added private-match Host Options for damage protection, player damage, Mega Damage, Infinite Ammo, Unlimited Essence, Unlimited Money, ground speed, air speed, and accuracy.

Player files changed: `Resources/360wide.data`, `Resources/600mouse.data`, `Resources/600wide.data`, `Resources/720wide.data`, `Resources/720widemouse.data`, `Resources/game.data`, `xlive.dll`.

## Game 1.5.0.08

- Private hosts can see all 21 match settings together. Click a number to select it and type its replacement. Restore to Default resets the draft. Apply saves changes in an existing lobby.
- Customize race HP and each gun’s base damage in HP. Player damage, ground speed, air speed and accuracy use percentages. Guests can open Match Info → Match Rules to see what the host changed.
- Attrition, Extraction and Raid use the original four-minute regulation rounds. Private hosts can enter 1–60 minutes. Raid keeps its one-minute sudden death.
- In-match chat uses RNA and Lineage colours. Chat delivery recovers better after an interruption.
- Fixed a case where death audio continued after respawning. Weapon events that exceed one update’s capacity carry over to the next update.
- Match reports collect Tree casts and round-end shot counts for investigation. Startup cleans up recognized old player trace files.

Player files changed: `xlive.dll`.

## Game 1.5.0.09

- Private-match settings apply to guests in the connected room. The client includes the Unlimited Essence payment fix, death-audio recovery and direct sender address correction.
- The public and ranked servers include the network receive fix and server observations for Tree, Strangle and Summon. The ranked reader and DLL pin match the new server template. Guest scoreboard reporting covers the game's usual ranked join.
- Ranked rotation groups full and small variants for recent-map preference and Best of 3 selection. A BO3 starts with the first assigned map, and each map requires a fresh ready check. Result validation checks the map, mode and assignment. The installer verifies the exact ranked executable and its BO3 launch instructions before stopping services.
- The ranked worker reads large result reports in a bounded stream and records a specific reason when a result needs inspection. The result reader can bridge short polling gaps when independent samples prove the same match, players and round state on both sides. A roster, map, mode or receipt mismatch can still require inspection.

Player files changed: `xlive.dll`.

## Game 1.5.0.10

- Fixed a bug where you could join your first ranked lobby, then have to restart the game to join the next one from the server browser.
- Fixed two reasons a ranked Best of 3 could stall between maps. Ranked can now verify the previous map’s result after a brief gap in the scoreboard data, and players who ready up while that check finishes keep their Ready status.
- Fixed a case where a completed Raid match went to Needs Inspection and awarded no Elo after a team scored in sudden death.
- Ranked now keeps the reason the bot sent a match to inspection, even if an admin cancels it later.
- Fixed the mouse and keyboard assignment lesson in Chapter 2 of Training. Tap Equip Ability (default Alt) to open the Assignment menu, point at Tree of Life or Resurrect, and press 1, 2 or 3 to assign it. The lesson now recognizes the assignment and cast.

Player files changed: `xlive.dll`.

Open reports at release included intermittent ability effects, missed shots, and lingering death audio.

## Game 1.5.1.0

- Fixed a private-match timer issue that could give players different countdowns. The guest keeps the host’s custom round length through the transition into play. The round clock now stops displaying negative seconds while the guest waits for the next phase.
- Fixed the Assignment menu for mouse and keyboard across all six guided Training chapters. Press Equip Ability (default Alt), point at an ability, and press 1, 2, or 3 to assign it. The lesson recognizes casts made with the assigned ability.
- Added a recovery for the death audio that could linger after a revive, including when the game gives the player a replacement body.

Player files changed: `xlive.dll`.

## Launcher 1.0 and 1.0.1

Launcher 1.0 shipped with game 1.5. Setup and installed version metadata use 1.0. The launcher retained the FPS-limit configuration fix and removed button tooltips. Launcher 1.0.1 corrected the transfer-size estimate on the install and update screens. The .06 to .07 update was displayed as 139.9 MB.

[Ranked service updates](docs/ranked.md) · [Release manifests and exact file hashes](catalog/releases.json)
