# R170 — TrinityCore/WPP historical opcode workflow and fail-closed exact 71240 candidate comparison

Parent R169: 159ff0478b5dd118e55bddaa9c65cedc14ebc5dc. Target remains **original unmodified retail 12.1.7.71240 Win-x64**, not 70961.

## Research from actual upstream commits and parsers

Official TrinityCore's historical 70961 source commit c4192c00729bfb1edf9d68dcb88e0a33b4c53e33 added seven distinct per-platform/arch/type build_auth_key 16-byte entries, build_info and an auth SQL migration. WorldSocket hashes the account session key with the exact selected client-build key and validates the HMAC using client/server challenge and AuthCheckSeed; an absent or mismatched key must refuse login, with no bypass.

The 12.1.5 opcode update is commit 34fd0ebd83247ef0f5f72ffe537789c9e4c78928. WowPacketParser's official V12_1_5_70340 opcode table is reused for builds up to 70961 and agrees with fork Opcodes.h for real handshake anchor constants CMSG_AUTH_SESSION 0x440001, SMSG_AUTH_CHALLENGE 0x4C0000, CMSG_PING 0x440006, SMSG_PONG 0x4C0009, CMSG_PLAYER_LOGIN 0x430016, SMSG_AUTH_RESPONSE 0x450001. **Those are a verified historical 12.1.5 baseline, not evidence for original 71240.** The WPP version-selection switch does not yet register build 71240.

According to TrinityCore maintainers, opcode values are obtained via client executable analysis and authoritative retail packet capture, usually using Ymir + WowPacketParser. Neither can be replaced by copying older constants. Ymir raw packet dumps may contain personal/private data and its normal instructions alter client cache: neither raw dump publication nor cache deletion was authorized here. Do not mix wowdev/TACTKeys CASC file keys or Blizzard build-info CDN configuration keys with build_auth_key.

## New real source and offline tests

Added tools/compatibility_71240/compare_71240_opcodes.py. Reads the actual current core Opcodes.h and official historical WPP Opcodes.cs as **explicit local input paths** and reports matching, missing or different historical values with anchored handshake checks; optional imported original 71240 offline IDA/Ghidra candidate observations require R169 fingerprint exact client identity, matching executable SHA-256, named known opcode symbols, numeric range, nonduplicated values and source offsets. Candidates are explicitly labelled **UNVERIFIED_STATIC_CANDIDATES_ONLY**, even if they pass format and hash checks, and the script **never edits source**.

Added tests/compatibility_71240/test_r170_opcode_candidate_gate.py with synthetic test cases for historical parity, unverified candidate changes, SHA mismatch, wrong build, duplicate numeric and duplicate symbolic opcode, unknown symbol. Tests contain no genuine 71240 keys/opcodes, accounts, packet payloads or client binary bytes. No performance claims until CI.

The R169 fix for R164 legacy whitespace-brittle regex and R169 read-only Win-x64 71240 executable fingerprint preflight remain in branch. Prior R168 native Windows, Ubuntu and macOS builds were green. Do not equate source-only Python source contracts with game login.

## Owner path / priority

First check latest CI and fix actual failures. To obtain genuine 71240 build auth key, reproduce upstream variant selection and compare real 71240 client binary using offline static disassembly with independently grounded Win-x64 WoW evidence before entering any 16-byte SQL value. To map 71240 numeric opcode IDs, compare Ghidra/IDA-extracted handler tables from the exact fingerprinted PE with WPP historical mappings using the new tool; corroborate with authorized and sanitized captures, don't trust the diff alone. Final acceptance still requires full protected runtime login, world entry and combat.

No need to launch the client yet: user will be notified with a tested, narrowly scoped read-only LENOVO procedure. Keep client/vault and DELL unchanged and PR #1 draft/unmerged. Continue with 71240 authentic binary evidence, not more self-derived declarations.
