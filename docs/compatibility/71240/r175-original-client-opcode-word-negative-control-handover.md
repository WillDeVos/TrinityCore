# R175 — Original 71240 opcode-word control and exact PE DWORD evidence (draft PR #1)

**Parent immutable R174:** `454b60f1729b8cdd5fdd5effded666bca18cd653`. Scope is only original unmodified Windows x64 WoW Retail **12.1.7.71240**, on owner TrinityCore branch `engineering/71240-five-db2-runtime-port-20261205`, protected **draft PR #1**. No merge or deployment.

## Verified CI before changes

At review, R174's two 71240 source-contract CI runs and two macOS arm64 runs completed successfully. Windows x64 and Ubuntu x64 matrices were still running (not failed at the time checked). Run the **new R175** CI independently after pushing; a local Python synthetic unit test is not a native C++ build or a gameplay acceptance test.

## Actual original-client evidence, strictly offline and read-only LENOVO

Used a non-elevated read-only Python in-memory probe (no files written) against the original owner-approved C: QA copy, which matched the **independently pinned 71240 SHA-256 `706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132`**. The official currently installed 71319 binary was read **as a negative control only**, with observed SHA-256 `0677a46bedbde45dc31826399b4e4e7abed7371bf5b97afc9659ee21e09fc7a4`. No 71319 value is accepted as evidence for 71240.

Aligned DWORDs with broad historical opcode-like shape were **7337** in 71240 .rdata and **1406** in .data. The longest .rdata candidate run contained **116 consecutive words** with **33 distinct values**. It began with pairs such as 0x2B002A and 0x2C002C and ended with 0x420041/0x41004C, which are consistent with UTF-16 ASCII character pairs rather than established packet handler IDs. An essentially corresponding 116-word run exists in 71319. Many other large runs are repeated values or arithmetic step sequences (one 71240 run 47 consecutive values starts 0x2D0000, 0x2D000C, 0x2D0018). **No authentic opcode or 16-byte Win-x64 build auth key was recovered.**

**Important lesson:** Four-byte hits, a dense opcode-looking run, or reuse in two builds do **not** establish opcode semantics. The original 71240 on-disk .text is highly entropic (R171); no static encrypted-code dispatch table was demonstrated here. Never copy historical 70961/70340 numbers or declare a 71240 mapping from these observations.

## Source changes (real, testable)

1. **Fix a substantive R174 evidence hole** in `tools/compatibility_71240/validate_71240_opcode_offsets.py`: R174 checked the asserted PE offset was within .text/.rdata/.data but *did not check the claimed numeric candidate existed there*. R175 now requires an exact little-endian 4-byte equality against the independently re-hashed original executable. It continues to return `opcodes_verified=false`, never modifies Opcodes.h or stores raw bytes. Existing synthetic PE fixtures are changed to contain real expected DWORDs at their asserted offsets; **two additional refusal tests** reject fabricated numbers at otherwise valid offsets.
2. **New repeatable read-only owner-data negative-control tool**, `tools/compatibility_71240/triage_opcode_words.py`: pins original 71240 executable/.build.info SHA-256 and exact observed 71319 control SHA-256, parses strictly valid on-disk PE .rdata/.data sections, compares candidate numeric runs across builds, detects common UTF-16-pair and regular-stride false-positive patterns, emits only aggregate counts/classifiers. Never emits game bytes or keys; no process access or launch.
3. **Eight synthetic tests** in `tests/compatibility_71240/test_r175_opcode_word_control.py` cover Unicode-like repeated words, identical/different 71319 controls, arithmetic-step runs, section exclusion, short/invalid runs, no raw byte output, and wrong exact-build refusal. All eight passed locally on Linux with synthetic stubbed imports; GitHub CI must prove the real repo imports and full suite.

## Auth path and next *actual* compatibility objective

Confirmed against actual first-party WorldSocket.cpp that the server selects `build_info` and variant-specific `build_auth_key` for `platform/arch/type`. It computes SHA512(account session key || selected client-build key) and HMAC-SHA512 over the challenges/AuthCheckSeed before continuing. Missing genuine 71240 Win-x64 key must **fail closed**. The latest inspected upstream master and WPP 12.1.5 tables still contain no authoritative 71240 opcode mapping, so neither the auth key nor numeric packet values may be fabricated.

**Next priority: independent semantic original-client evidence**, not further historical byte-count scanning: a trustworthy 71240 Win-x64 auth-key variant and actual packet-handler xrefs from an *authorized isolated private-only runtime*, or corroborated legitimate first-party upstream 71240 evidence. Before any game launch, separately establish private-only QA configuration AND genuine network isolation (a portal directive alone is insufficient). The existing two protected 71240 copies lack Config.wtf, so R173 correctly refuses active observation. Only then prove original client 71240 authentication, login, world enter and gameplay with explicit owner authorization. Do not circumvent login/anti-cheat/TLS, touch original client/vault or DELL, or merge draft PR #1.

**Owner action:** None required for this source-only contribution; any future original-client runtime experiment requires a separate narrowly defined approval. R175 CI outcome must be checked before saying green.
