# R167 — WDC5 native column-metadata bounds correction and test cases

Parent R166: `06bea13a04ae25965d7182f600556109d11551cc`. Original target remains **retail 12.1.7.71240**.

## Actual first-party C++ correction

`src/common/DataStores/DB2FileLoader.cpp` used `_header.ColumnMetaSize` as an unchecked read length into an array allocated as `_header.TotalFieldCount * sizeof(DB2ColumnMeta)`. If the file's declared column-meta length exceeded this allocation, a malformed WDC5 input could overwrite heap memory; a shorter metadata length could leave fields uninitialized. This pass adds a 64-bit multiplication/equality check **before** the read and an explicit packed-entry `sizeof(DB2ColumnMeta) == 24` assertion. Good WDC5 inputs remain unchanged. No version fallback or cryptographic/packet change.

`tests/common/DB2FileLoader.cpp` adds in-memory Catch2 native tests exercising the real production `DB2FileLoader::LoadHeaders` path: valid 24-byte entry; malformed 23-byte, 25-byte, and 0xFFFFFFFF lengths must fail with the dedicated size error before any unsafe read. Synthetic data only, no owner files or client runtime.

## Native CI and limits

At the time this code was prepared, R166 Windows x64, Ubuntu x64, macOS arm64, and the independent DB2 contract job were all **queued**, with no job failures or successful completion to report for that SHA. This new R167 commit will enqueue native CI; do not claim those native regression cases passed until the GitHub job confirms them. Existing R162 Ubuntu Clang 17 native build passed previously.

The remaining key compatibility blockers are **unverified original 71240 Win-x64 auth key**, **authentic exact-build client numeric opcodes**, and **full original-client WDC5 record/runtime/world-entry evidence**. This patch is a genuine defensive native-loader correction, **not** a resolution of the client login blocker. The separate upstream generic fix PRs #32183/#32184 already exist; do not duplicate them.

## Owner diagnostic gate

**Do not ask the owner to run the client yet.** The next request must include a tested, narrowly-scoped, read-only LENOVO capture plan with sanitized/allowlisted output, actual filenames, reproducible trigger and no secrets, cookies, account tokens, session keys or sensitive packet payloads. Do not edit the installed official retail client or its vault; do not start DELL or deploy SQL without separate authorization.

Draft PR #1 unmerged. Client, client vault, DELL, production databases, config, accounts untouched. Continue next with completed native CI results, source failures if any, followed by key/opcode evidence research and testable WDC5 records.
