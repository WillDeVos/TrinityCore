# R188 — WDC5 compressed-column whole-entry size correction

Parent R187 `b9aa2c1db09edf3f05ee6dd17ff233fd5d352e2e`. Target original retail 12.1.7.71240 Win-x64. Owner clarified that concurrent work and previously owner-restricted read-only client access are authorized. This removes owner-imposed restrictions, not independent tool safety or an existing writer's ownership requirement. No client/vault or DELL writes, no original client read or import during this round. PR #1 remains draft/unmerged.

## Independently verified previous evidence
- R186 all nine workflows completed successfully (eight standard native/source push and PR workflows plus real Ghidra smoke).
- R187 source-contract push and PR each actually passed 110/110 (jobs 145815766331 and 145815789280); native jobs still running on initial check.
- Official TrinityCore and WowPacketParser checked again. Latest official action-slot update is already integrated byte-for-byte in R187. No new supported 71240 opcode/key information.
- Historical owner-authorized private R136 offline CASC probe verified 41 exact original 71240 TraitSystem records and 287 typed field reads. This is existing aggregate evidence, not a new read, not whole-client runtime proof, and not an authentication key or opcode mapping.

## Actual production correction
Inspected real `DB2FileLoader::LoadHeaders` in the current fork. Compressed pallet, pallet-array and common-data allocations used integer division of AdditionalDataSize by entry width, then requested all AdditionalDataSize bytes from the input. A partial trailing entry creates an allocation/read length mismatch. This is a genuine loader defect separate from original-client authentication. R188 checks that each compressed payload has a whole number of its respective native entries before allocation or reading. Correctly aligned compressed data follows the same prior loader path. No new protocol values, authentication changes or SQL migration.

New Catch2 native tests load aligned 4-byte pallet/pallet-array and 8-byte common entries, and verify that partial-entry declarations are refused before any additional-data read. The negative test intentionally supplies only headers; it never creates an overflowing data payload. Two source regressions check the three actual production allocation paths and native tests. Expected 112 source tests; native C++ regressions must pass actual Ubuntu Catch2 CI before claiming completed validation.

Upstream PR search for DB2 AdditionalDataSize and WDC5 pallet changes returned no matching PRs at the time checked. Existing unrelated draft upstream PR32183 and PR32184 are not duplicated. This patch is a generic loader correction appropriate for later isolated upstream contribution after native tests; no new upstream PR created yet.

## Remaining blocker / next action
LENOVO status remains connected but reports multiple active Codex workers and cannot determine the current repository ownership (not a git repository). Previous protected-file import denial recorded in private R151 was an independent tool safety restriction. Owner permission is acknowledged, but does not override the tool's constraints. No blocked operation retried and no indirect host or connector route used to circumvent it. Reuse the existing Ghidra/JDK25 installation if a permitted original-client analysis route becomes available. Original 71240 exact build-auth and named numeric packet semantics remain unresolved. **No verified playable original client**. Continue actual CI and exact-build compatibility evidence; do not generate fake or historical keys, change packet formats without evidence, touch DELL or merge.
