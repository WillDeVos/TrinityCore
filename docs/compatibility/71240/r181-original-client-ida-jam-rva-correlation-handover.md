# R181 — Original 71240 client dispatch/JAM handler-RVA correlation, no forged opcodes

Parent immutable R180 `92f192e29bd06c7b795a7c53381cbf815500c65c`. Exact original Blizzard retail **12.1.7.71240 Win-x64 only**. Branch `engineering/71240-five-db2-runtime-port-20261205`; draft PR #1 unmerged.

## CI findings and actual work

R179 has **all eight GitHub Actions push+PR workflows fully green**, Windows x64, three Ubuntu matrices, macOS arm64 and two source-contract checks. R180 both source-contract CI PASS with 66/66 tests each; native jobs were still in progress at start of R181. Check their actual completed status (and R181 checks), fix only real native failures; do not claim green while compiling.

R181 implemented `tools/compatibility_71240/analyze_71240_dispatch_jam.py`, an actual runnable offline translator for **two original WoW reverse-engineering artifact formats**, after reading the public 2026 source of agatho/ida-wow-analyzer's `opcode_dispatch_switch.py`, `opcode_dispatch_recovery.py` and `core/autodump.py`. Existing per-build opcode offsets/static DWORD comparison in our earlier R170/R174/R175 tools does NOT identify client dispatch; this new code instead **joins client-side handler RVAs from IDA switch export with independently extracted client JAM message handler RVAs and direction**. Emits compact per-function semantics `(direction, suggested wire ID, actual handler RVA, client JAM record name)`, clearly labeled unverified and without carrying original packet data, memory/code bytes, credentials or secrets.

Critically, the upstream third-party analyzer can compute `wire_opcode` by a family-shift mapping inferred from *historical* TC opcode catalogs; `tc_name` can also be inherited from historical source. R181 does **NOT** treat either as original 71240 truth. It specifically distinguishes original `opcode` (catalog index, NOT wire), `wire_opcode` (inferred, candidate ONLY), original client JAM handler RVA (independent link), and actual client JAM name. Matching RVAs is stronger semantic evidence than naked bytes in .rdata but **still not verified numeric original-client opcodes** absent client control-flow/case-level corroboration.

Input format is exactly the named JSON outputs from that open-source analyzer, *not arbitrary invented evidence*. The CLI requires explicit original `Wow.exe` and `.build.info`, verifies exact **SHA256** against previously owner-verified original 71240 on-disk files (`706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132` and `d3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7`) via existing `inspect_retail71240`, refuses non-71240 builds, conflicting handler names, duplicate numeric suggestions and reversed direction. It does NOT run WoW, require native injection, access live network, patch the client, modify SQL/Opcodes.h or print private paths. An export's claimed provenance is not independently cryptographically bound to its exact source executable; separate genuine code-flow corroboration remains mandatory.

14 synthetic independent Python unittest cases cover real external JSON layouts, two-direction RVA joins, missing wire vs catalog, non-original SHA, 70961/71319 rejection, ambiguous names, unknown address, direction mismatch, fake inherited TC labels, malformed wire, source immutability and zero case proof. These are synthetic analysis checks, NOT real 71240 numeric values or recovered original key.

## Finding and next practical actions

Public GitHub code search + web comparison for `71240 build_auth_key` and numeric client handler mappings produced no independently substantiated exact 71240 Win-x64 key or handler map. **Do not copy** 70961, 69893, 69382 or other versions' keys/opcodes; `0x71240E35` is a Battle.net service hash, NOT the build number. The new `agatho/ida-wow-analyzer` approach requires original-client decompilation/IDA Pro output and may not work on original protected on-disk `.text` (entropy ~7.9998); do not claim it was executed against original QA. Only a separate authorized, isolated read-only workflow with genuine client semantics and established provenance may elevate the evidence state.

Next:
1. Complete R180/R181 Windows/Ubuntu/macOS native CI; fix actual failures.
2. Seek genuine client-specific 71240 16-byte Win-x64 WorldSocket build auth key and original-client numeric full-opcode case/dispatch control-flow proof. Once available, marry an independently verified client case label and handler target with the JAM RVA link before changing `Opcodes.h`.
3. Retain R173 private portal AND independent network isolation authorization before any original-client runtime; no Blizzard client launch, passwords/packet dumps, DELL deployment or protected LENOVO client/vault writes in R181.

**Status:** exact 71240 still **NOT playable**, no authentic key/handler numeric IDs. R181 has a functioning offline semantic analysis bridge ready for real evidence, not a fictional compatibility breakthrough. PR #1 stays draft/unmerged.
