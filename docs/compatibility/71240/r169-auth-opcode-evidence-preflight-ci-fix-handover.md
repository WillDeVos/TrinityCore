# R169 — CI regex correction and safe local retail 71240 executable evidence preflight

Parent R168: \`56abb7f3a35399b924945834520cb484038df121\`. Target **unmodified original 12.1.7.71240 Win-x64**.

## Native CI evidence

At verification, R168 **Windows x64, all three Ubuntu native configurations (GCC13 with tests; Clang17 with and without test build), and macOS arm64 succeeded**. The separate R168 Python DB2 source-contract workflow **failed 13 R164 tests** due to a brittle regex requiring literal spaces in field descriptors after later metadata formatting updates; R166 independent 26-table verification uses a whitespace-insensitive matcher. R169 fixes the **actual failed legacy assertion** to accept optional whitespace around the source tokens while preserving field-by-field strict comparisons; no production DB2 metadata fields are relaxed or changed.

## First-stage original binary evidence

Added \`tools/compatibility_71240/inspect_retail71240.py\` and \`tests/compatibility_71240/test_r169_owner_exe_fingerprint.py\`. This offline, read-only tool reads the actual PE header to enforce Windows x64 PE32+, verifies the Blizzard \`.build.info\` product \`wow\` matches only **12.1.7.71240**, and computes SHA256 for the executable and metadata. It emits JSON with **no absolute path, account name, key bytes, packet payload, or raw build-info rows**, and explicitly marks authentication key/opcode discovery as unverified. Synthetic PE tests cover success, wrong build, wrong architecture, ambiguous build-info and redaction. Default is stdout only; it performs zero writes, process execution, network access, memory access or client modifications.

**Do not run the client.** This is a safe *inventory capability*, not a verified source of the 16-byte build authentication key or opcode names. When an owner diagnostic is truly needed, first confirm exact local protected paths and test a command without modifying the client. The build key named in Blizzard \`.build.info\` is a **CDN/build configuration key**, not TrinityCore \`build_auth_key\` and must never be treated as equivalent.

## Historical implementation research

- TrinityCore authentic prior build commit \`c4192c00729bfb1edf9d68dcb88e0a33b4c53e33\` added **seven distinct 70961 platform/architecture/type 16-byte build_auth_key rows** and a corresponding build_info row, realm build update, and SQL migration; analogous previous build \`ac851cc19eb9e9031105a115671e6070525e6100\` for 70783. Auth key is per-build **and** variant. The original 71240 Win-x64 WoW value has not been independently recovered.
- Opcode update follows major protocol changes: TrinityCore core commit \`34fd0ebd83247ef0f5f72ffe537789c9e4c78928\` ported packet/DB2/schema on 12.1.5; \`0178383ac8e34d4b55f7d2fac3f036e1d13c6125\` added a missing opcode. TrinityCore/WowPacketParser has a 12.1.5.70340 version table reused through 70961, **but no proven 71240 table yet**.
- TrinityCore recommends authorized retail Ymir capture parsed by WowPacketParser, combined with client binary reverse-engineering for opcode discovery. Ymir's README explicitly warns that raw sniffs contain personal data, and its normal instructions delete Cache. **Neither raw private sniffs uploaded to GitHub nor client-cache deletion is approved here.** Prefer offline static source/binary analysis followed by separately scoped, sanitized capture only when justified.
- \`wowdev/TACTKeys\` provides CASC content encryption keys; those do **not** establish TrinityCore's game WorldSocket \`build_auth_key\`. Likewise the \`.build.info\` CDN build key is unrelated.

## Next critical path

1. Confirm R169 DB2 contracts CI green while keeping native tests green; remediate real failures.
2. On an isolated, legally obtained copy of the exact 71240 executable, identify the **Win-x64-WoW auth-key candidate** using grounded binary analysis, compare to known 70961 methods if that original reference binary exists, and verify independently before SQL integration; do not infer keys from other builds. No client patching, debugger hooking or HMAC bypass.
3. Extract exact 71240 CMSG/SMSG handler IDs through documented static analysis plus independently verifiable evidence. Reconcile with actual TrinityCore \`Opcodes.h\` and WPP. Never invent mappings.
4. After authorization and read-only LENOVO capture is tested, explicitly tell the owner when to run the client and what to collect safely. Preserve DELL and client vault.

Draft PR #1 unmerged. No client, DELL, production SQL, authentication/session key, account or real login changed. **Not playable yet.**
