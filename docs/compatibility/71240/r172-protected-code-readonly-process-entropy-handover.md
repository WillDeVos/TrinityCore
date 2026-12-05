# R172 — Original WoW 71240 protected code evidence and tested read-only API design

Parent R171 `59933b3151de17264d44dd5cd25d846bc9d9802f`. Keep draft PR #1 unmerged and the installed original client/vault/DELL untouched.

LENOVO **real original build** verification: 71240 test copy and F: playable vault PE32+ `Wow.exe` identical SHA256 `706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132`, `.build.info` SHA256 `d3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7`. Official installed `C:\Games\World of Warcraft\_retail_\Wow.exe` is **71319**, not usable for 71240 validation.

More direct source evidence: on-disk `.text` (62,158,336 bytes) entropy 7.9998 / 8; **15,175 of 15,176** four-kilobyte windows 7.9–7.97, last 7.8785; zero low-entropy windows. Bounded naive x64 RIP-relative MOV/LEA checks to historical opcode-byte pattern locations found no convincing direct xrefs. This is strong evidence for protected/encoded code but does not establish exact protection or impossibility of all static analysis. Known 70961 Win-x64 key bytes not found; no 71240 key or opcode mapping claimed.

**Actual Windows read-only API validation**: On LENOVO, Python `ctypes` `OpenProcess(0x1010)` and `ReadProcessMemory` read exactly 4096/4096 bytes of the *same synthetic Python process's buffer*, with contents matching; `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32)` + `Module32FirstW` reported own module image base. The game has NOT been started/inspected and compatibility/protection access to the actual game remains unverified.

New first-party **`tools/compatibility_71240/observe_71240_text_pages.py`** refuses all wrong builds, hashes, mismatched process paths and unknown PIDs, uses minimal read-only OS process permissions and a matching loaded main module base, scans at most **128** spaced 4096-byte `.text` pages (0.5 MiB), and emits only **aggregate entropy statistics** and booleans. It does NOT start a process, elevate privileges, inject/debug/patch code, capture packets, export raw memory, key or credentials. If anti-cheat/protection refuses, it stops without retrying privileged operations. Synthetic unit tests cover entropy, page limits, output privacy and denied access; verify R172 CI before use.

**Not yet client-launch-ready:** The API was tested only on a synthetic Python self-process, not WoW; owner must explicitly opt in to an isolated local copied-client run once CI and safety review finish. The entropy witness helps decide whether runtime code differs from disk, NOT obtain auth keys or opcodes. Do not copy 70961 auth keys, invent opcode IDs, bypass HMAC, publish raw captures, delete game cache or touch DELL.

Next: validate native and source-contract CI, refine a safe step-by-step owner-run capture and check actual decoder/handshake evidence only after proper authorization; preserve draft PR.
