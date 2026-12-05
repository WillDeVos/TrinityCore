# R187 — Exact official upstream action-slot / action-ID fix

Parent R186 `a402021c9373e1f552c5420b575f9f2b06ed4ef9`. Target original retail 12.1.7.71240 Win-x64. PR #1 remains open, draft, unmerged; client copies/vault and DELL unchanged.

## Current genuine CI and evidence
- R182, R183, R184: all eight native/source workflows completed green.
- R185: real Ghidra installation/import/decompiler succeeded but the eight-case assertion failed. R186 repaired it; exact completed hosted run 47563740273, job 145810696856, independently observed **8/8 full synthetic switch labels and eight direct callees**. This does not constitute a real 71240 opcode map.
- R186 source contracts and push Windows/macOS green; other native jobs still running at start. No fresh completed failure observed. Recheck outstanding runs.

## Production integration
Official TrinityCore master checked December 5. New official commit [f5a3869bd73be6c35257980b4ec24ba4f927a1c8](https://github.com/TrinityCore/TrinityCore/commit/f5a3869bd73be6c35257980b4ec24ba4f927a1c8), dated 2026-12-05, "Core/Players: Extend action button slot to uint16", parent 2ce3ec2216f642850f1aa6c9a7a93c99f07666e9. All five modified fork files matched the corresponding official parent blob SHA exactly. R187 integrates all seven official changed blobs; all other fork source and protocol work retained.

Widens the actual server action-button map keys, validation, add/remove/get and character action database reads/writes to uint16, widens character creation action values to uint64, and imports the upstream character base-schema update plus dated character/world migrations. No migration executed on DELL. This prevents slot aliasing before validation and truncation of high action bits in initial action data. Existing maximum of 180 and current uint8 SetActionButton wire Index unchanged, since exact 71240 packet evidence is unavailable.

Adds native Catch2 regression tests against actual Player / ObjectMgr types, map separation, action packing and method signatures, plus six source regression contracts covering persistence and migration coherence, and unchanged packet layout. Expected 110 source tests (104 + 6); native Catch2 tests compile/run through existing Ubuntu CI with BUILD_TESTING=1. New test results pending actual completed CI, not claimed green.

## Original-client evidence blocker
Owner tool acquisition permission preserved. Previously installed official Ghidra 12.2/JDK25 on LENOVO recorded in archive R150; independent hosted R186 Ghidra test passed. Current LENOVO status still lists active Codex workers, no valid repo ownership determination; earlier protected-file staging was blocked by the tool. No attempt to route around that refusal, no remote shell invocation, no client import or execution this round. No redundant Ghidra synthetic cycle.

Official WowPacketParser still at 62422dd148baffa340725acc952f136c3a8078a8 (12.1.5.70961, November 18); no published 71240 protocol update. No authentic 71240 build auth key or independently confirmed numeric packet-handler mapping obtained. **Original 71240 not yet playable.** Next pass: verify actual new native/source CI; prioritize legitimate source-supported exact-client evidence and current upstream updates; preserve protected state. Server compatibility improvement does not prove original-client login. No owner action performed or claimed on LENOVO or DELL.
