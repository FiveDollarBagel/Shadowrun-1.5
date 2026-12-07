# From the retail PC game to 1.5

The player distribution consists of 300 files. The official launch reused the restored internal 1.7.2 payload under public version 1.5. The retail-facing executable in the published manifest is `Shadowrun.exe`, SHA-256 `c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567`. Use the machine manifest for all fingerprints.

## How the changes are applied

The game loads an x86 `xlive.dll`. Its exports implement the interfaces the game expects from Games for Windows Live. They connect the original menu and simulation code to the replacement account, discovery, transport and profile services. In the client source, `xlive_generated.c` brings together include files for feature families. The release builder also rewrites sections of that translation unit before compiling it. Read both the source and the builder when tracing a hook. The public and ranked dedicated DLLs are built separately for their own executable and memory layouts.

The retail renderer and UI scenes remain important inputs. The mod combines authored XUI scene replacements, asset-path redirections, modified game resource archives, HUD art, and native handlers that bind new controls to gameplay. The directory listing alone will miss runtime changes. A decompiled port can route the original scene load, input and model functions directly. For physical files, use the per-release file ledger, including the six resource archives revised in .07 and the DXVK configuration revised in .06. The texture member list and verifier identify the Health and Essence HUD inputs by layout. [HUD archive verifier](../native/resources/verify_hud.py)

## Establish the baseline

1. Install or extract the Windows game from a known copy of the original media. Locate the directory containing the actual game executable and its Resources folder. If the disc has installer cabinets, complete the installation or unpack the cabinets before comparing.
2. Run `python tools/compare_install.py "/path/to/retail/install" catalog/launch-files.json` from the repository. Repeat against `catalog/current-files.json`. The output separates file additions, changes and local-only files, and includes before/after digests for modified files. It reads both inputs. The manifests omit download locations.
3. Use `catalog/releases.json` to walk from launch through every public update. Use `catalog/client-history.json` to identify affected source files per version. To recover an earlier client, copy `native/client` to a scratch directory and apply the listed reverse patches, newest first, using `patch --fuzz=0 -p1 -i /absolute/path/to/file.patch` from that directory. The series covers the tracked client implementation and builder files. It stops at the launch source checkpoint.
4. Compare archive members where the packed file hash changed. A source port can implement the same resource or scene changes without reproducing the original archive byte layout. SHA-256 comparison answers a different question from behavioral equivalence.

No authenticated clean-disc image or clean installed-file hash inventory was available for this catalog. The two 300-file manifests describe actual published installs. A complete retail-disc-to-launch byte inventory still requires the clean input in step 1.

## Build the native roles

Use Python 3.11 or later, Zig with x86 Windows MSVC support and the Python package `pefile`. The launcher build specifies Zig 0.14.1. Use a separate empty work directory for each native role.

```sh
python tools/build_native.py client /tmp/sr-client --zig /path/to/zig
python tools/build_native.py public /tmp/sr-public --zig /path/to/zig
python tools/build_native.py ranked /tmp/sr-ranked --zig /path/to/zig
```

The client result is `build/a1.dll` and the dedicated result is `build/xlive.dll` under each work directory. The probe DLLs are for offline fixtures. A shareable rebuild contains replacement endpoint defaults, so its checksum differs from the published binaries. Use the historical release hashes for identification and the rebuilt binaries for isolated port tests. [Porting map](porting.md)
