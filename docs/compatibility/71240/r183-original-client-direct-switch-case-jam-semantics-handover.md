# R183 — Source-authoritative IDA original full-switch-case extraction, exact 71240

Parent immutable R182 `4868bd20d97fe7f0d5e26af54ef89339d2b4565b`. Target **only original Blizzard Retail 12.1.7.71240 Win-x64**, protected engineering branch `engineering/71240-five-db2-runtime-port-20261205`; PR #1 stays open, DRAFT, UNMERGED. All original LENOVO client/vault and DELL unchanged.

## Research and substantive new executable source

Independently reviewed official IDAPython 9.x API documentation (`ida_xref.calc_switch_cases`, `ida_nalt.retrieve_input_file_sha256`, `ida_nalt.get_imagebase`) and public `agatho/ida-wow-analyzer` opcode dispatcher source. The upstream third-party `wire_opcode` can be inferred from prior TC opcode families; it is **not** a direct client numeric case. R181/R182 joined its inferred candidates to client JAM handler-RVAs without promoting them to authentic mapping.

NEW `tools/compatibility_71240/export_71240_ida_switch_cases.py` extracts, in a *pre-existing original-client IDA database*, the numeric **full switch-case labels** returned by IDA, their exact branch target RVA, the function-start RVA containing that branch target, the switch RVA and default target. It does NOT use family shifts, external named-opcode mappings, TC source-derived opcode labels, raw four-byte string hits, static `.rdata` pointer indices or opcode guesses. IDA input SHA-256 must equal the previously verified exact original 71240 Win-x64 `Wow.exe` SHA `706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132`. SHA is read directly from the loaded IDB input provenance; no filename, locally set build field or claimed historical mapping is accepted as replacement. Each switch must actually have code targets inside original `.text`. Low-sized case indices, default jumps and targets outside `.text` are never upgraded into numeric opcode evidence.

The independent offline `correlate_with_jam()` path then joins these original *direct* case→function RVAs to independent original client JAM message names and CMSG/SMSG direction. This is a stronger protocol-analysis route than the R181 inferred wire opcode because the numbers are from the decoded switch, not a historically guessed family shift. Conflicting case values/functions or ambiguous JAM names are rejected.

**Critical limitation:** Even a full case label matching a client JAM function does not yet prove the switch actually dispatches decrypted network opcodes; unrelated program switches are possible. The output is `DIRECT_NUMERIC_CLIENT_SWITCH_AND_JAM_RVA_CANDIDATES_ONLY`, with `numeric_opcode_handler_semantics_verified=false`. Client decryption/control-flow validation and a proper packet source trace are still required before changing `Opcodes.h`. The client .text on disk was reported protected/high entropy in R176, so this source cannot conjure missing decoded code; there is no real IDA 71240 export provided or processed in R183.

Source contains an optional IDA-console entrypoint `write_from_ida(output_path, switch_addresses=None)` writing JSON outside the client/vault, with no overwrite. Independently runnable CLI correlates a prior direct-switch export with client JAM JSON. No client startup or process access, no packet capture, DLL injection, database changes, runtime monitoring, secret collection, code dumping, network operation or C++ production changes. No IDA installed or original 71240 IDB was available in this run.

## Tests and CI handover

New 18 synthetic contract tests cover actual IDAPython case-value/target shapes, distinct raw numeric vs inferred family ID, correct client JAM CMSG/SMSG source, default/low-index rejection, exact file hash, wrong 70961/71319 build, missing/ambiguous handler target, synthetic numeric collisions, immutable export, and no fabricated original key. Old 81 Python source tests remain. R183 source-contract should contain **99 tests** if all executed; verify actual CI, fix real failures. Native Windows x64, Ubuntu x64 gcc/clang and macOS arm64 must finish independently before claiming green.

At R183 start: R179 all eight native/source CI workflows green. R180 both source 66/66, macOS push and PR and PR Windows green; remaining Ubuntu and push Windows still building. R181 source CI failed on 0xBADD handling; R182 fixed *real source*, not tests, and **both R182 push/PR source workflows passed 81/81**. Outstanding native builds remained active without reported failures. Recheck all workflow conclusions.

No authenticated **71240** Win-x64 16-byte `build_auth_key` discovered. No independently corroborated original-client numeric opcode-handler semantic ID established. Do NOT copy 70961, 69893, 69382, or 71263 values; service hash `0x71240E35` is not a build, and on-disk historical opcode DWORD values are not proof. Client is still **NOT playable**.

## Next meaningful engineering pass

1. Verify and repair real R180/R181/R182/R183 native CI failures.
2. Complete original client exact-build **binary-relevant** evidence: real Win-x64 build_auth_key corroboration via the authentic client proof implementation, and independently confirmed direct packet-dispatch (opcode case → handler) control flow (not just synthetic tests, inferred `wire_opcode` or vtables). Only then update real `Opcodes.h` and SQL.
3. Preserve explicit R173 private portal AND independently validated network isolation before any original-client run. Preserve LENOVO C:/F: copies/vault and DELL; PR stays draft/unmerged.
