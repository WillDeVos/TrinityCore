# R171 — Verified real retail 71240 PE identity and fail-closed binary static inventory

Parent R170: `2e724d7969d5c64008c432729f3a67a3db27f19b`. Protected branch: `engineering/71240-five-db2-runtime-port-20261205`, draft PR #1 unmerged.

## Genuine native owner LENOVO evidence (strictly offline and read-only)

Examined only the previously authorized WoW private development paths. Found the **actual original 12.1.7.71240** executable in TWO preserved copies:
- `C:\WoWRetailR128QA\retail-12.1.7.71240-testcopy\_retail_\Wow.exe`
- `F:\WoW-Retail-Singleplayer\PlayableClients\retail-12.1.7.71240-20261202-dbf57657\_retail_\Wow.exe`

Both are Windows x64 PE32+, 80,753,360 bytes, FileVersion `12.1.7.71240`, and **identical SHA256 `706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132`**. Both matching `.build.info` SHA256 `d3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7`; `.build.info` has exactly one `wow` product row, Version `12.1.7.71240`. Compared separately: the official current installed client at `C:\Games\World of Warcraft\_retail_\Wow.exe` is **12.1.7.71319**, NOT the target, and must never be treated as 71240 evidence. The earlier expected path without suffix `-testcopy` did not exist.

Read-only Python `pefile` confirmed sections: .text 62,158,336 bytes, .rdata 12,768,256, .data 2,356,736; actual PE section offsets 1,024; 62,159,360; 74,927,616 respectively. Exact-match old public 70961 Win-x64 WoW and WoWC authentication key byte patterns yielded **zero forward/reversed raw occurrences** in the 71240 binary, which does NOT imply no key exists or establish a 71240 key.

Historical 12.1.5 WPP opcode values scanned as raw four-byte little-endian data in the 71240 PE sections:
| Historical name (NOT verified for 71240) | .text | .rdata | .data |
| --- | ---: | ---: | ---: |
| CMSG_AUTH_SESSION 0x440001 | 0 | 1 | 1 |
| SMSG_AUTH_CHALLENGE 0x4C0000 | 0 | 187 | 47 |
| CMSG_PING 0x440006 | 0 | 1 | 0 |
| SMSG_PONG 0x4C0009 | 0 | 0 | 0 |
| CMSG_PLAYER_LOGIN 0x430016 | 0 | 0 | 0 |
| SMSG_AUTH_RESPONSE 0x450001 | 0 | 1 | 0 |

A read-only control comparison of official **71319** shows nearly identical historical occurrence patterns, proving these simple matches **do not themselves reveal 71240 opcode handlers**. Do not copy previous values, guess keys, or treat byte hits as mapped packets.

All scans were memory-only, no client process, no game executable patch, no memory hooks, no network, no dumps, no credentials or private packet payloads, and no writes to the original client or vault. Host has `python`, `pefile`, and `capstone` already available; Ghidra/IDA/llvm-objdump not found. The connected LENOVO Codex workers were not changed or interrupted.

## Actual first-party engineering

New `tools/compatibility_71240/probe_pe_71240.py` reproduces this **fail-closed PE-section-scoped, fingerprint-checked** scan from an exact `Wow.exe` and matching `.build.info`. Imports the R169 provenance tool and rejects any SHA mismatch, wrong build, invalid/overlapping/out-of-file sections or non-Win-x64 PE. Reports only section sizes/offsets and named historical signature hit counts, explicitly marking `auth_key_verified=false` and `opcodes_verified=false`. No client data, keys, payloads, paths or private strings are emitted. Never edits the executable or authenticates.

New `tests/compatibility_71240/test_r171_pe_71240_static_probe.py`: synthetic PE32+ with .text, .rdata, .data; checks exact-build refusal, SHA refusal, overlap/out-of-file invalidation, no data leakage, and raw historical pattern-count semantics. No real Blizzard binary committed.

## Build and compatibility state

R168 native **Windows x64, three Ubuntu configs, macOS arm64 all PASSED**. R169 isolated DB2 source-contract fix and R170 contracts PASSED. R170 macOS native passed as observed; Ubuntu/Windows were still in progress at last look. R171 source-contract and native CI must be checked before claiming the new tests pass.

**NOT playable**: exact original 71240 Win-x64 WoW HMAC key and numeric opcode mapping still unverified. Next pass must use the now-confirmed exact client's code/data cross-references with Capstone/Ghidra or a separately scoped offline binary analyzer; do not infer semantics from raw byte occurrence. Prefer truly verified key/opcode evidence before SQL/packet changes, then separately authorized isolated startup/login. The owner does **not** need to run WoW to capture packets yet. Client, client vault, DELL, production SQL, credentials untouched. Draft PR unmerged.
