# R179 — Original-auth continued-session native 40-byte proof, no key guesses

Immutable parent: R178 commit 38e7d0a5105a646bc25e1e191f9c12ca25da0213.
Exact target original Blizzard Win-x64 WoW Retail 12.1.7.71240; protected branch engineering/71240-five-db2-runtime-port-20261205, draft and unmerged PR #1. NO gameplay or genuine original 71240 opcode/auth-key proof is claimed.

## R176/R177/R178 native CI

Before R179:
- R176: **all eight workflows completed success** (Windows x64, three Ubuntu x64 matrices, macOS arm64, two source contracts).
- R177: two source contracts, two macOS arm64 and one Windows x64 successful; remaining duplicate Windows/Ubuntu native runners compiling. No observed failed run.
- R178: two source contracts PASS, one macOS arm64 native PASS, Ubuntu Clang-with-cache matrix PASS; remaining native compilation in progress and no observed failure.

R179 must obtain its own native CI results. Never call CI all-green until both push and PR checks complete.

## Real production source semantic evidence, verified against upstream

Directly examined upstream TrinityCore master WorldSocket.cpp (same existing callback, SHA bb4a6dc01c12929b813e6bfe2fe9381b46d22523) and the fork's AuthenticationPackets.h/AuthenticationPackets.cpp/cryptography AuthDefines.h.

WorldSocket::HandleAuthContinuedSessionCallback authenticates an **instance/world-socket continuation** after a primary login; unlike the main authentication, it uses the previously derived *40-byte* SessionKey, not the original 64-byte bnet account KeyData and not the 16-byte variant-specific build_auth_key. Actual AuthContinuedSession wire fields are uint64 connection key, 32-byte local challenge, 24-byte digest, plus native realm address etc. The server HMAC input is the raw **little-endian** eight bytes of that uint64 connection key, then local challenge (32), server challenge (32), ContinuedSessionSeed (32), HMAC-SHA512 keyed by the full 40-byte SessionKey. Only first **24 bytes** are compared. Existing upstream/fork callback used ordinary memcmp; verify the wire semantics before replacing.

## Substantive original production change

Added typed CalculateAuthContinuedSessionProof() in src/server/game/Server/WorldSocketAuth.h with exact existing 40-byte SessionKey typedef and 64-bit connection key, static little-endian target assertion and three exact 32-byte challenge/seed arrays. Moved the *existing* continued-session HMAC calculation from production WorldSocket callback into this tested helper. Kept its algorithm and call-site ordering unchanged, and replaced ordinary digest memcmp with OpenSSL constant-time CRYPTO_memcmp over AuthContinuedSession::DigestLength == 24 bytes. Existing primary proof (64-byte account + 16-byte variant key; first 24-byte proof) remains untouched. Missing account, mismatched digest, and closed-socket behavior remain fail-closed. No secret/key/packet logging was added.

Extended native tests/game/WorldSocketAuth.cpp with a fully **synthetic** independently calculated continued-session SHA512/HMAC known-answer and five changed-input tests (40-byte derived session key, 64-bit connection key, local challenge, server challenge, seed). Added tests/compatibility_71240/test_r179_continued_session_proof.py for exact real production source widths/order and independently derived Python stdlib known-answer.

Synthetic test inputs:
- Derived session key: bytes 00 through 27 (40 bytes; not an original user/account key)
- Connection key: 0x1122334455667788, serialized in little-endian 88 77 66 55 44 33 22 11
- Local challenge: 00..1f, server challenge: 20..3f, synthetic continued-session seed: 40..5f

Independent Python HMAC-SHA512:
98f9aa541e35b57d9f6050274b6a99c2aec1891d6c031aab2bdea85d5437b565178526ee2c1d9ca15ecd2a7f72fa9919d64d2b6dfddbc6834a723209

First 24 on-wire bytes:
98f9aa541e35b57d9f6050274b6a99c2aec1891d6c031aabe647de25

This tests server algorithm integrity; it does NOT uncover a WoW 71240 executable's opcode IDs or genuine private build auth key.

## Authentic original-client boundary

Pinned original 71240 Wow.exe SHA256 706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132, original Wow_loader.dll SHA256 6a286736f08f748e70e48c64541d6b88f31462d01d70dfcd9542a0181c93df44. R176 demonstrated all common loader code .text identical with official 71319 control; only protected .eid differs, no authenticated opcode/variant build key recovered. R175 already ruled out historical 70961 and UTF16-looking byte patterns; GitHub search and upstream/WowPacketParser source contain no authentic target 71240 opcode/key mapping in this investigation. Do not copy previous versions, infer keys from TACT/CASC CDN hashes, disable HMAC or fabricate SQL build_auth_key rows. Real original 71240 remains **not playable**.

No access to player secrets or original-client process was needed. LENOVO C: QA, F: vault, installed Blizzard retail and DELL unchanged. No game launch, memory dump, network routing or account/database mutations. PR #1 is draft/unmerged.

Next: validate R179 native CI and fix actual C++ compile failures, then prioritize genuine Win-x64 original 71240 build auth key and numeric CMSG/SMSG handler evidence. A genuine isolated, authorized client runtime test must first pass R173 private-only portal gate AND independent network isolation. Do not silently change the protected client/vault or run unisolated tests.
