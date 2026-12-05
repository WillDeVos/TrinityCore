# R195 — Authentication-only upstream provenance checkpoint

Parent R194 `300de04151c371bed8866337f8f513d0fc88e5a7`. Owner explicitly requests full focus on authentic 12.1.7.71240 Windows x64 retail WorldSocket build authentication and LENOVO Codex CLI assistance. This checkpoint is documentation only, not a new auth implementation or key recovery.

## Actual verified evidence, December 5, 2026

- Official TrinityCore master remains [f5a3869bd73be6c35257980b4ec24ba4f927a1c8](https://github.com/TrinityCore/TrinityCore/commit/f5a3869bd73be6c35257980b4ec24ba4f927a1c8), dated 2026-12-05 12:45 UTC. Official README identifies 12.1.5.70961.
- Read and inspected official auth seed at that exact commit, blob 429a105274a3c242c08ce416cca1610f87206809. Parsed 1,180 existing build_auth_key rows. Highest build 70961. **Zero rows for 71240**. Latest auth seed history commit [c4192c00729bfb1edf9d68dcb88e0a33b4c53e33](https://github.com/TrinityCore/TrinityCore/commit/c4192c00729bfb1edf9d68dcb88e0a33b4c53e33), 2026-11-18 08:39 UTC, updates allowed build to 12.1.5.70961. It includes seven platform/arch/type variants. Exact intended retail variant is (71240, Win, x64, WoW), not WoWC, ARM64 or Mac.
- Fork R194 auth seed blob f56bd19eb5d22398864d9273755a6a82cd6663ce has the correct 71240 build_info identity but **zero 71240 build_auth_key rows**.
- GitHub code search exact terms "71240" and "build_auth_key" in SQL returned zero matches. Official PR search 71240 found six open PRs, none publishing verified target build authentication metadata; official issue search returned five unrelated gameplay items. Repository search endpoint was unavailable in the connector, so this is not an exhaustive audit of every fork. Public web search found build identity and existing upstream source but no trustworthy target build-key publication.
- WowPacketParser remains 62422dd148baffa340725acc952f136c3a8078a8 (12.1.5.70961, 2026-11-18). No new exact-build protocol release identified.

## LENOVO Codex status and actual limitation
Read-only connected host status succeeded at 22:15 CET. Two codex.exe processes and multiple associated workers are active. Status could not establish repository ownership (not a git repository). Existing connected host shell has a writer-ownership restriction; prior protected-file analysis was independently refused. Owner authorization is retained, but this pass did not launch Codex CLI, delegate a refused operation to Codex or access original client files. No claim that an existing Codex process is working on authentication. No raw keys copied to this document.

## Decision and next step
Authentic target build-auth value remains unknown. No unrelated DB2 work, no synthetic authentication fixtures, no guessed key, no auth bypass or packet changes. The already tested native WorldSocket proof/key-schedule code remains unchanged. The next valid milestone is a trustworthy publicly published or otherwise appropriately authorized and independently verifiable exact-build interoperability update; verify its provenance and variant before any integration and run isolated native server tests. Do not retry a refused protected-file operation through another tool. No new compatibility tests executed for this documentation-only checkpoint.

Client/vault and DELL unchanged; PR #1 remains draft and unmerged. Original 71240 login and gameplay remain unverified.