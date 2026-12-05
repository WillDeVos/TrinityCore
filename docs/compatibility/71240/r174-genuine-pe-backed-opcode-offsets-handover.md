# R174 — Genuine 71240 PE-backed opcode evidence offsets (unmerged draft)

**Parent R173:** 0d8f2f1d70bdc6607e27194d7f31aaad51b3688f. This continues the same strictly original **WoW Retail 12.1.7.71240 Win-x64** compatibility branch and **draft PR #1**; no merge or deployment.

## What changed in real source

Added tools/compatibility_71240/validate_71240_opcode_offsets.py, an **offline, read-only** second-stage witness for the existing R170 opcode candidate comparator. R170 accepted a declared file_offset once a fingerprint JSON matched; that did **not** prove the offset referred to the actual original executable. R174 now independently reopens the executable and Blizzard .build.info, re-verifies their SHA-256s against the **previously measured exact C:/F: 71240 hashes**, checks each identity field against the supplied fingerprint, hashes the on-disk executable again, validates PE32+ section bounds/non-overlap with R171 pe_sections(), and refuses any candidate offset that does not contain four full bytes in exactly one .text, .rdata, or .data section. The new tool refuses missing, malformed, contradictory or alternate-build evidence and never accepts arbitrary CLI overrides to the pinned original hashes. The output contains only symbol-to-section metadata, counts and coarse status; no executable data, auth key, client path, account, packets or machine memory are exported.

**Crucial limit:** A real file offset, even in .text, is **not** evidence that the associated numeric value is an actual 71240 packet handler opcode. The output remains UNVERIFIED_STATIC_CANDIDATES_ONLY, opcodes_verified=false, auth_key_verified=false; there are still no proven original 71240 opcode mappings or WorldSocket auth key. No source opcode numeric values or database auth keys were changed.

tests/compatibility_71240/test_r174_opcode_pe_offsets.py exercises synthetic Windows x64 PE sections, in-range/out-of-range/straddling offsets, provenance mismatch, modified executable, wrong build and failure of original pinned hashes against a synthetic binary. This uses **no retail executable** in CI. Existing R161–R173 source and native tests continue unchanged.

## Current CI and hardware evidence

Before R174, the R173 head was independently confirmed green on GitHub Actions for **Windows x64, three Ubuntu x64 matrices, macOS arm64, and the 71240 Python source contracts**. R174 requires its own CI check after pushing. The author verified Python syntax locally before publishing; do not treat that as a native owner-client proof. The user-owned existing C: QA copy and F: vault, installed Blizzard 71319 client, DELL server, account DB and production schema remain untouched. No game launch, memory observation, cache deletion, packet capture, client download or config write was attempted.

## Next substantial compatibility work

1. Examine the original exact 71240 executable code/data semantically, not raw historical 70961/70340 byte hits, to find independently supported WorldSocket Win-x64 16-byte variant-key evidence and genuine packet dispatch mapping; use the R174 PE-backed candidate gate, then semantic verification before changing build_auth_key or Opcodes.h.
2. An authorized private-only client test must **first** have an isolated _retail_/WTF/Config.wtf with a real private portal and independently confirmed isolation. R173's preflight correctly refuses the two existing client copies while this is absent. **Do not launch, silently rewrite vault/client, or use live Blizzard connections.** A portal directive alone is not network isolation.
3. Later, only after authentic build key and opcode evidence, test isolated authentication, login, world enter, combat and singleplayer/autobalance; keep **draft PR #1 unmerged** pending owner approval. Do not copy old build keys, guess packet IDs, disable auth or touch DELL.

No new steps required from the owner for this read-only source contribution.
