# DXVK, the pink-screen fix and Raku’s HD UI Elements

Three parts of Shadowrun 1.5 affect what players see. **DXVK** lets the PC game render through Vulkan. **The native pink-screen fix** targets three shaders when the game uses Windows Direct3D 9. **Raku’s HD UI Elements** provides the higher-resolution menus, scoreboard and HUD on either renderer. All three are included in the normal player release.

## Choosing a renderer

Close Shadowrun, open **Launcher → Settings**, change **DXVK**, then launch the game again.

| Launcher setting | What happens on the next launch |
| --- | --- |
| DXVK on | The game loads its local 32-bit DXVK 2.7.1 library, `d3d9.dll`, to translate Direct3D 9 to Vulkan. The launcher enables **Show FPS** and **Limit framerate**. |
| DXVK off | The launcher renames that same file to `d3d9_off.dll`. Windows can then load its system Direct3D 9 library. On that route, the game checks for the shaders associated with the pink screen. |
| DXVK unavailable | If both filenames exist, the game folder is missing its DLL, or the active file is an unrecognized wrapper, Settings reports that state. Close the game and finish any pending launcher update or repair before changing renderers. |

Toggling DXVK renames the recognized DLL in place. It checks for a 32-bit Windows DLL with a DXVK marker, takes the update lock and leaves a conflicting or unknown file for the player to resolve. The launcher handles a disabled installation during updates and repairs. The release manifests record the distributed DLL and configuration fingerprints. [Launcher toggle](../launcher/Source/ShadowrunLauncher/ShadowrunLauncher.Core/DxvkSetting.cs) · [Launcher tests](../launcher/Source/tests/Dxvk.Tests/Program.cs) · [Published file hashes](../catalog/current-files.json) · [Upstream DXVK 2.7.1](https://github.com/doitsujin/dxvk/releases/tag/v2.7.1)

### Frame cap, FPS counter and VSync

| Setting | How Shadowrun 1.5 uses it |
| --- | --- |
| **Limit framerate** | Accepts 1–1,000 FPS. The launcher suggests 144 when enabling a new limit. Turning it off writes a cap of 0. DXVK 2.7.1's D3D9 renderer uses `d3d9.maxFrameRate`. An older launcher wrote `dxvk.maxFrameRate`, which could display a saved limit without enforcing it. A valid explicit D3D9 setting takes precedence during migration. |
| **Show FPS** | Toggles the `fps` item in `dxvk.hud`. Other selected overlay items are preserved, including when the previous setting was the `full` preset. |
| **Vertical Sync** | Set this in the game's Video options. Version 1.5.0.06 changed the packaged `d3d9.presentInterval` from 0 to −1 so the game can control it. The client recognizes the old project configuration and updates that setting without overwriting the player's frame cap. The accompanying game-side change corrected the 30 FPS VSync lock. |
| **Fullscreen refresh rate** | The game preserves the display adapter's active fullscreen refresh rate when it creates or resets the display. This works with either renderer. Refresh rate is the monitor's mode in Hz. The launcher limit controls the rate at which the game renders frames. |

The .06 configuration also shipped with `d3d9.maxFrameLatency = 1`, `dxvk.tearFree = True`, `dxvk.allowFse = True` and the FPS overlay enabled. Its template still contains the legacy frame-cap key. For a manual cap of 144 on this distribution, the effective setting is `d3d9.maxFrameRate = 144`. [Frame-cap logic](../launcher/Source/ShadowrunLauncher/ShadowrunLauncher.Core/FrameRateSetting.cs) · [FPS overlay](../launcher/Source/ShadowrunLauncher/ShadowrunLauncher.Core/FpsHudSetting.cs) · [Config migration](../native/client/dxvk_interval.inc) · [Display refresh](../native/client/refresh_rate1.inc) · [Release history](../CHANGELOG.md)

## Why there is a native pink-screen fix

On affected PCs, the original Direct3D 9 renderer could start the game but draw the scene pink. The 1.5 player DLL carries three shader replacements from the historical Karaduz Test A fix. This lets the native path apply them without placing a second graphics wrapper next to the executable. The project source identifies the originals by the CRC32 identifiers used in the Helix shader filenames.

| Original shader ID | Replacement in the shipped source |
| --- | --- |
| `74D0FB31` | A minimal pixel shader 3.0 program. Its stored text has no executable colour calculation. |
| `A0F68AAE` | Samples the luminance texture and selects between offset and original samples. |
| `6E7ACBE0` | Replaces a post-processing shader that uses exposure and tone-mapping parameters. |

At startup, the client checks where Windows loaded `d3d9.dll` from. When it is the system library, the code intercepts device creation and then pixel-shader creation. It compares the incoming shader bytecode with the three known fingerprints. On a match it uses the 32-bit `d3dx9_43.dll` assembler to build the replacement. Unmatched shaders, assembly failures and failed replacement creation follow the game's original creation path. Local DXVK and other local D3D9 wrappers skip this native hook. [Native implementation and all three shader sources](../native/client/hd58_native_pink.inc) · [Startup integration](../native/client/xlive_generated.c) · [DirectX prerequisites](../launcher/Source/ShadowrunLauncher/ShadowrunLauncher.Core/PrerequisiteSetup.cs)

Early test builds HD56 and HD57 copied Direct3D method tables and crashed during startup before any replacement shaders ran. HD58 kept the original tables and changed only the device-creation and shader-creation entries. For a decompiled port, the equivalent place to apply the replacements is the renderer's own shader-creation function. Check the original fingerprint, assemble once when the shader is created, and retain the original shader on failure.

**How to verify the fix on an affected PC.** With DXVK off, enter a solo match and inspect the scene. The trace marker `HD58 NATIVE_PINK installed` confirms that the native path was selected. `HD58 PINK_MATCH A/B/C` reports matches, successful overrides and per-shader failures. A successful override proves that the replacement was created. A correctly rendered scene confirms the visual result. The retained HD58 checkpoint records static validation. It does not establish a visual pass across affected GPUs. Repeat the same scene with DXVK on to compare the two paths.

## Raku’s HD UI Elements

**Raku created the HD artwork and UI package.** The 1.5 project integrated it with the new multiplayer menus, host settings, keyboard and mouse controls, and server browser. Players receive the integrated assets through the launcher. Developers can get both the prepackaged v1.1.0 resources and the editable inputs from Raku’s release. [HD UI Elements v1.1.0](https://github.com/Raku-Dev64/Shadowrun-Texture-Decoder/releases/tag/v1.1.0-HD-UI) · [v1.1.1 HUD texture update](https://github.com/Raku-Dev64/Shadowrun-Texture-Decoder/releases/tag/v1.1.1-HD-UI)

| Area | Visible changes in the HD package |
| --- | --- |
| Menus and scoreboard | Larger text, adjusted layout and sharper frames and buttons. Higher-resolution race and party-leader icons in the lobby and scoreboard. |
| HUD, shop and weapons | Redrawn magic, tech, weapon and HUD icons, scope and Smartlink graphics, and buy-menu artwork. The pack also fixes a stray texture at the upper left when using Enhanced Vision. |
| Lobby and race selection | Restores the Max Players help text, gives Preferences a larger mouse target and revises the descriptions of each race's traits. |
| Notifications and connecting screen | v1.1.0 corrects transparency in notification windows, updates the connecting-screen graphics and text placement, and revises the SMG icon and tech artwork. |
| Health and Essence | In v1.1.1 Raku hand-corrected the bar and ramp textures to remove compression artifacts. Game **1.5.0.07** integrated them across all five HUD layouts. The bar already matched in .06. The ramp was the changed member. |

**What 1.5 changes in code.** When the client recognizes the HD shell skin and supported Host, Lobby, Training and Video scenes, it merges in the 1.5 controls at load time. Further adjustments keep the Training prompt aligned, the Video display-mode choices working and the in-game text legible. The server browser also needs a compatible listing tag. The integration recognizes the exact HD `core.toc` and `game.toc` indexes and supplies the corresponding tag while preserving the game's original comparison. [Scene integration](../native/client/hd1.inc) · [Scene fingerprints](../native/client/hd1_assets.inc) · [Menu text](../native/client/menu_native16.inc) · [Browser compatibility](../native/client/hd2.inc)

**Rebuilding the artwork.** The v1.1.0 raw package contains 32 XUI scenes, 48 PNGs, 26 DDS files, a texture mapping CSV and per-file patch notes. The decoder reads the game's texture files into PNGs and encodes correctly formatted DDS files back into its texture formats. Preserve the member paths, format, mipmaps and archive allocation when repacking. The 1.5 manifests identify the final published archives. [Raku’s texture tools and editing instructions](https://github.com/Raku-Dev64/Shadowrun-Texture-Decoder) · [Game resource integration](game.md)

**Verifying the .07 update.** The two members are `bars.texture{himip}` and `ramps.texture{himip}`. Compare them in `360wide`, `600mouse`, `600wide`, `720wide` and `720widemouse`. The repository lists all ten paths and SHA-256 digests. The verifier reads the installed archives through their TOC offsets and compares the bytes with the two v1.1.1 inputs supplied under `Payload/Textures` beside the verifier. [Member paths](../native/resources/hud-members.txt) · [Expected digests](../native/resources/hud-checksums.txt) · [Archive verifier](../native/resources/verify_hud.py)
