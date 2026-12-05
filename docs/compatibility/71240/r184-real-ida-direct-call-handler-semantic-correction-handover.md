# R184 — Fix the original-client dispatcher-vs-handler semantic attribution

Parent exact R183 commit `2d57721446043a848b928b7518264f422551c8ee`. Target **only genuine Blizzard Retail 12.1.7.71240 Win-x64**. Existing protected branch, PR #1 DRAFT/UNMERGED. LENOVO client copies/vault and DELL unchanged.

## Actual source defect identified and corrected

R183 correctly gathered IDA's native full numeric switch-case label/branch target but made an unwarranted inference when it treated the **containing function** of that switch target as the candidate JAM handler. In production binaries, a switch case often enters a *block inside the common dispatcher* and then CALLS a separate JAM packet handler. Merely equating the containing function's RVA with a JAM reader can fabricate an opcode mapping, and is not acceptable original-client proof.

R184 changes the **real R183 exporter source** `tools/compatibility_71240/export_71240_ida_switch_cases.py`:

- From each IDA-decoded case branch, traverse its exact IDA basic block via `ida_gdl.FlowChart()`, enumerate **original code** with `idautils.Heads()`, read its outgoing **direct CALL references** with `idautils.XrefsFrom()` and `ida_xref.fl_CN/fl_CF`.
- Accept only actual direct calls to a discovered function entry located in original `.text`. Do not follow indirect thunks, name guesses, cross-block successors or speculation.
- Record `direct_call_target_rvas` alongside actual numeric case/target/containing-dispatcher RVAs. A case lacking direct CALL evidence now produces *zero* handler links rather than a guessed link to its containing function.
- `correlate_with_jam()` now matches **direct callee RVA** to the independent client's JAM handler RVA and derives direction/name from JAM, not from stale historical TrinityCore `Opcodes.h`, `wire_opcode` or family-shift inference.
- Never marks the resulting candidate as a verified network packet opcode: even a direct CALL in a client switch block can still be unrelated to the decrypted WorldSocket packet dispatcher; authentic data-flow from the packet-opcode read to that switch remains necessary.

The previously existing R183 synthetic test fixtures were updated with **explicit synthetic direct CALL evidence** to model real dispatchers, not weakened into accepting unsupported mappings. Five new negative/positive tests establish that the containing dispatcher is not silently treated as a handler, real callee can differ from containing function, out-of-`.text` calls don't qualify, invalid source calls are rejected and IDA source actually uses direct CALL xrefs. R183's original 18 tests plus five new tests and prior R182 81 tests should yield **104 tests**. Verify actual CI test count and outcomes.

This is genuine executable protocol reverse-engineering source engineering, not just another static checksum guard. The original 71240 executable is protected; no original IDB/call graph export was available in this session. No original-client numeric values or build-auth key have been claimed. The exact Win-x64 16-byte `build_auth_key` is still missing, as is verified original-client opcode→handler packet control flow. Thus **71240 is not playable**.

## CI findings and next action

- R180 push full source, native Windows/macOS/Ubuntu CI **all green**. R180 PR Windows/macOS/source green, Ubuntu still in progress at start of R184.
- R181 source-contract 79/80 failed for sentinel 0xBADD and remains recorded historically; R182 corrected actual parser source and 81/81 source tests passed on both push and PR. R181 native builds mostly in progress with macOS PR green.
- R182 push macOS green and source 81/81 both green; others still compiling at start.
- R183 source jobs had been queued, then began checkout; native Windows/macOS running, Ubuntu pending. Recheck exact job status; if genuine compiler or test failure is found, repair rather than claiming green.
- R184 must pass both source-contract test runs (104 expected), and independent Windows x64, macOS arm64, Ubuntu x64 gcc/clang native CI. Do NOT report in-progress native workflows as successes.

Original pinned executable SHA-256 `706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132`. R184 only reads already-loaded, original verified IDA input with exact SHA-256; no game run, packet interception, key export, executable patching, injection, network interaction or local client/vault writes. PR #1 draft/unmerged; no server or DELL operations.

Next: validate R183 and R184 CI; obtain true original-client `Wow.exe` direct packet opcode input->decoded switch->called handler data-flow and the actual variant-specific WorldSocket build auth key from genuine source-backed original 71240 client evidence. Apply `Opcodes.h`/auth SQL **only after independent proof**, never by transplanting 70961 or synthetic material.
