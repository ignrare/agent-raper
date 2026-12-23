# Windows x64 validation

Local Windows runner, 23 December 2026. Debug, Release and AddressSanitizer passed 15 tests each. The source policy, formatting and Rust Clippy checks passed. MSVC analysis emitted warnings in third-party Dear ImGui sources. The packaged executable passed its rendering test after extraction and all three payload hashes matched.

| Temurin | Clean | Logging off | Startup agent | Dynamic attach | Selected JVM through report |
| --- | --- | --- | --- | --- | --- |
| 8 | Pass | Pass | Pass | Pass | 10 ms |
| 17 | Pass | Pass | Pass | Pass | 10 ms |
| 21 | Pass | Pass | Pass | Pass | 10 ms |

The four controlled scenarios per runtime yielded 0 false confirmations in 12 runs. The production rule catalog is empty. False negatives cannot be measured without approved prohibited fixtures. The five classification paths use synthetic evidence. A CLEAN verdict only describes completed checks.

Each timing covers one selected clean JVM after discovery, including saving both files. Five report fixture invocations writing two pairs each took 95 ms together. Three hidden single-frame desktop processes took 277, 233 and 231 ms through exit. Sampled peak working sets were 41,213,952, 41,320,448 and 41,373,696 bytes. These small samples do not predict performance on a game.

Edge loaded the offline report at 1280 by 720 and 390 by 844. View tests covered navigation, 0, 1, 14, 15 and 10,000 synthetic confirmed cases. Desktop checks covered 600 by 338 rendering, process selection, cancellation before acquisition, invalid target, missing report rejection, successful output and duplicate scan prevention.

No Minecraft, Fabric or Forge environments were supplied. Interactive keyboard and multi-monitor DPI checks, closing during a blocked read, default browser integration and a clean-machine installation remain unverified. The local package is unsigned. Hosted CI has not run on this working tree.
