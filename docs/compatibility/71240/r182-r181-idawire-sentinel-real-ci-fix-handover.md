# R182 — Fix genuine R181 numeric sentinel CI failure; restore original-client evidence pipeline

Parent: exact R181 commit `6ebab29b37fbf4a70252003eb525c67008573553`. Target unchanged: **original Blizzard Retail 12.1.7.71240 Win-x64**, protected engineering branch `engineering/71240-five-db2-runtime-port-20261205`, PR #1 remains draft/unmerged.

## What failed and what was fixed

R181 original source-contract CI independently ran all **80 tests** on both push and PR. **79 passed and 1 failed**, `test_explicit_wire_zero_and_sentinel_are_refused`, because `number()` accepted `0xBADD`, TrinityCore's reserved `UNKNOWN_OPCODE`, as an alleged original client wire opcode. This was an actual source defect, not runner noise or test flakiness.

R182 fixes actual parser source in `tools/compatibility_71240/analyze_71240_dispatch_jam.py` by rejecting **0xBADD**, along with existing zero, malformed and out-of-range values. It adds a regression to ensure that the *catalog* field cannot silently carry this sentinel either. This retains strict separation of speculative historical catalog values from client on-wire candidates. The original failing test is unchanged and must now pass.

Source contract must now run **81** exact-build Python unittest tests; native Win/Ubuntu/macOS R181/R182 pipelines require separate evidence and cannot be reported green until completed. R179 all eight workflows previously verified green; R180 source contracts both green at 66/66 and macOS native push/PR green; Windows/Ubuntu were still compiling on last check.

## Actual compatibility engineering preserved

R181 built a genuine runnable independent binary-semantics correlation pipeline for real external `wow_opcode_dispatch_switch_<build>.json` and `wow_jam_messages_<build>.json` formats from the public 2026 agatho/ida-wow-analyzer source. It joins handler RVAs and client JAM record names/directions without fabricating a client numeric opcode. R182 restores this pipeline's integrity, does not merely weaken the contract. The source analyzer itself has **not** been run on an original 71240 decompiled client export: it passed only synthetic recorded-shape tests.

No independent exact 71240 Win-x64 16-byte `build_auth_key` or source-verified numeric CMSG/SMSG client handler mapping has been discovered. Neither 70961 historical opcode IDs nor unrelated service hash `0x71240E35` may be reused. No old build keys or opcode guessing, no fabricated SQL, HMAC bypass, network/gameplay claims, client launch, native injection, LENOVO C:/F: copies/vault modification or DELL operations. No production/server/database writes and no PR merge.

Next: finish R180/R181/R182 source and native CI, fix actual failures. Independently obtain authentic original Win-x64 71240 build auth key and original-client full-opcode switch case/handler evidence; only after independently verified semantic provenance should production `Opcodes.h` be edited. A separately authorized isolated private-network test is mandatory for real original-client login, as described in R173. **Still not playable.**
