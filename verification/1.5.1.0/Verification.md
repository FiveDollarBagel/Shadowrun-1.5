# 1.5.1.0 verification

## Private match clocks

The old guest selected the host’s regulation length through a check that also required the live lobby pointer and ready flags. A failed check wrote the four-minute default into the mode object on the next clock read. The HUD then formatted the signed number of seconds directly. The host already used its own regulation duration to decide whether to advance the round.

With a five-minute custom limit and 246 seconds elapsed, temporarily clearing the guest’s lobby pointer reproduced a host display of 0:54 and a guest display of −6 seconds in the published 1.5.0.10 binary. The 1.5.1.0 binary showed 0:54 on both. The guest keeps the authenticated timer through the lifetime of the joined private party. Leaving, changing to a different room, starting Training, or joining a dedicated server restores the standard timer. The HUD and scoreboard floor the displayed regulation time at zero during a phase change.

The offline replay exercised Attrition, Extraction and Raid at 1, 2, 4, 5 and 60 minutes. The host selected round end or Raid sudden death at expiry. The separate Raid sudden-death clock retained its one-minute duration. The runs used the retail executable with simulated host, guest and clock state. They reproduce a cause of the player report. No capture of the reported match was available.

## Training and death audio

Keyboard and mouse replays exercised all six guided chapters, both Training catalog layouts and two executable load addresses. They opened the retail Assignment menu with Equip Ability, assigned all three slots, cast with the modern ability bindings and observed the retail lesson notifications. Regression tests also exercised bot matches, gamepad controls, focus loss, rebound controls and action locks.

The death-audio replay ran the final release DLL against the retail revive dispatcher, camera logic and audio-bank data. It covered a revive receiving a replacement body, a delayed audio-bank action, an interrupted revive, a second death and a different player's revive. These tests check state and dispatch. The intermittent sound still needs confirmation from live play.

## Release checks

All 27 player publisher and submission tests passed, including publish, retry, corrupt payload and rollback. A local HTTPS fixture checked both launcher manifest versions, DLL hashes and byte ranges. The release changes only the managed player DLL in the 300-entry launcher manifest. Production status and the live download are checked by the Windows publish command.

## Rebuild and replay

Apply `source-from-1.5.0.10.patch` from the root of the complete 1.5.0.10 source tree with `patch --batch --fuzz=0 -p1`. Use the regular client builder and Zig 0.17.0. The private audio test is already included in this delta.

The commands below use the source root as the working directory. Set KIT to the extracted release, EXE and CORE to your retail Shadowrun.exe and core.data, OLD_DLL to the published 1.5.0.10 player DLL and BUILD to a writable output directory. The Python replays use pefile and unicorn.

```sh
ZIG="$ZIG_BINARY" python3 -B Source/Client/build.py "$BUILD"
python3 -B "$KIT/Developer/test_clock.py" "$EXE" "$BUILD/probe.dll"
python3 -B "$KIT/Developer/test_shipping_clock.py" "$EXE" "$OLD_DLL" "$KIT/Developer/1.5.0.10-clock.json"
python3 -B "$KIT/Developer/test_shipping_clock.py" "$EXE" "$KIT/Player/Payload/xlive.dll" "$KIT/Developer/1.5.1.0-clock.json"
python3 -B Source/Client/verify_tutorial_assignment.py "$EXE" "$BUILD/a1.dll" "$OLD_DLL" "$BUILD/probe.dll"
python3 -B Source/Client/verify_tutorial_keys.py "$EXE" "$BUILD/a1.dll" "$OLD_DLL" "$BUILD/probe.dll"
python3 -B "$KIT/Developer/Audio/test_revive_dispatch.py" "$EXE"
python3 -B "$KIT/Developer/Audio/test_revive.py" "$KIT/Developer/Audio" "$EXE" "$KIT/Player/Payload/xlive.dll" "$KIT/Developer/Audio/1.5.1.0-rvas.json" "$CORE"
```
