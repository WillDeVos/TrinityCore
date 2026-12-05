# R186 — Real hosted Ghidra execution and genuine machine-code normalization repair

Parent R185 `e6bc47eeebc948c143645699034451582045cd7d`. Owner has authorized legitimate tools. Target original retail 12.1.7.71240 Win-x64 only; PR #1 draft/unmerged; LENOVO client/vault and DELL unchanged.

## Actual tool use, not a queued-only claim

GitHub hosted workflow 47563325096 job 145809353917 **downloaded official Ghidra 12.2, verified pinned SHA256 (ghidra.zip: OK), installed official Java 25, compiled an actual PE32+ Win-x64 synthetic native executable, started Ghidra headless, imported it with Portable Executable loader and x86:LE:64, auto-analyzed native code, executed our real Java script and completed one decompilation.** It then failed the strict 8-case verification: R185_GHIDRA_CANDIDATES=0. This was an actual analyzer defect; do not describe R185 full smoke as green.

Independent local clang/lld fixture binary inspection and direct PE byte/table decoding determined an exact real instruction sequence:

- Native normalization is 32-bit add ECX, signed immediate 0xff8eff00; unsigned compare ECX,7; JA default.
- RIP-relative LEA RAX identifies the actual table. MOVSXD RCX,[RAX+RCX*4], ADD RCX,RAX, JMP RCX use signed 32-bit relative offsets.
- The inverse base of the native immediate is 0x710100 (synthetic label, NOT a WoW opcode).
- Independent direct decoding of all eight real PE table entries and their direct calls **passed 8/8**: fixture cases 0x710100..0x710107 map respectively to callee RVAs 0x1000,0x1020,0x1040,0x1060,0x1080,0x10A0,0x10C0,0x10E0. Table RVA 0x2000, default RVA 0x117E. Neither data nor executable is the original client.

## Real production analyzer change

`R185GhidraCases.java` now additionally decodes this exact native x64 guarded relative jump-table instruction form at Ghidra-discovered computed jumps, validating all seven instruction boundaries/lengths and function membership, full opcode numeric range derived from actual imm32, unsigned bound, real default target, fully initialized non-executable table, signed relative offsets, valid code targets and actual direct callee RVAs. Does not recover arbitrary normalized indices using a historical family guess, invent packet dispatch or alter program bytes. Output distinguishes source `ghidra_decompiler_full_label` from `x64_guarded_relative_table_instruction_decode` and logs actual decompiler/low-label/machine candidate counts. Unsupported instruction forms are left unlinked. Strict eight full cases/eight direct callees assertion is retained.

The hosted workflow must now execute the repaired analyzer and verify the full eight-case expected test. Genuine original 71240 executable remains unavailable in this sandbox; tool install on LENOVO not claimed. Current owner-host shell access did not establish exclusive workspace ownership while other Codex workers were active; no conflicting shell invoked. The R185 user-local checksum-pinned PowerShell bootstrap remains ready, original copies untouched. No original-client network connection, login key recovery, packet opcode proof, upload, patching or protection bypass.

R184 source CI actual both push/PR 104/104 green. R182 all 8 workflows green; R181 all native platforms green and its historical source failure was fixed by R182. R183/R184/R185 remaining native and source workflows need recheck. R186 new hosted Ghidra run needs independent completed logs; never call pending CI passed. 71240 remains not playable pending real client evidence. Continue to obtain genuine original-client static evidence using the installed legitimate tools in an authorized local isolated context, without fabricating auth keys or opcodes.
