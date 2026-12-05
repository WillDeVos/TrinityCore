# R177 — Native WorldSocket 24-byte authentication proof integration, no fabricated 71240 key

**Parent immutable R176:** `ccd43b7f2ea08541c625d5b07f78cec0b76d1409`. Target **only genuine original Win-x64 WoW Retail 12.1.7.71240**. Source branch `engineering/71240-five-db2-runtime-port-20261205`, draft PR #1 unmerged, not playable. Do not modify the original C: or F: game copies, DELL, production SQL/accounts, keys, or network configuration.

## Native CI status

At R177 authoring, **R176 source contracts 57/57 PASS** and one macOS arm64 pass; the remaining R176 native matrix was still in progress (not failed at last check). Check ALL R176 results and R177's new native CI independently before claiming green.

## Genuine server protocol semantics, not an old-build guess

Reviewed actual `src/server/game/Server/WorldSocket.cpp`, `src/server/game/Server/Packets/AuthenticationPackets.h`, `src/server/shared/Realm/ClientBuildInfo.*`, `src/common/Cryptography/{CryptoHash,HMAC}.h`. The current WorldSocket callback gets the build from the authenticated account, finds the exact `platform/arch/type` row in that build's `build_auth_key` vector and **refuses missing build or missing variant with ERROR_BAD_VERSION**. The preexisting proof algorithm is:

`SHA512(account.Game.KeyData || exact_variant_16_byte_build_auth_key)` as HMAC key; then `HMAC_SHA512(local_client_challenge || server_challenge || AuthCheckSeed)`; compare **first 24 bytes only**. Actual `WorldPackets::Auth::AuthSession::DigestLength` is **24**, not 64. No key fallback, challenge-order change or alternate build spoofing is acceptable.

## New substantive production source and independently derived native test

Moved that *actual* digest computation into `src/server/game/Server/WorldSocketAuth.h` as a small typed C++ inline function and updated **real production `WorldSocket.cpp`** to call it unchanged after existing exact-build and variant selection. Replaced the prior ordinary `memcmp` of the 24-byte auth digest with OpenSSL's **constant-time `CRYPTO_memcmp`**, preserving its exact comparison length and ERROR_DENIED behavior. A compile-time assertion checks that the protocol digest is not larger than the full HMAC. Does not log packet bodies, keys, account secrets or proofs. This is native source engineering, not another static scanning heuristic.

Added `tests/game/WorldSocketAuth.cpp` native Catch2 integration tests using synthetic 40-byte account session key, synthetic 16-byte build key, and synthetic three 32-byte challenges/seeds. The **independent Python 3 hashlib/hmac known-answer full 64-byte vector** is:

`8bd503389d3646c52b4a0b2d656ca141f4c2a642299aea7b7a1f76eedb19d5b45570b6581f0dbf4e3608017518dfcc6bfb532de5fe1459c5fb2756ca0625809a`

Tests check full proof equality and the genuine 24-byte wire prefix; mutate the account key, build key, both challenges, and seed individually to verify every part affects the wire proof. All bytes are synthetic—not a 71240 client secret. No HMAC bypass, auth downgrades or numeric opcode edits.

## Critical original-client results and blocker

R176 real pinned 71240 and 71319 loader comparison found **10 identical sections including all 33,525,248 .text bytes**; only protected `.eid` differs. This is *not* a packet handler or key location. No known public source validated exact 71240 WorldSocket build auth key or packet dispatch opcode table in this pass. The original 71240 client remains **not playable** pending both. We must obtain genuine client semantic code/packet evidence, not replay prior 70961 key, use CASC/TACTKeys as WorldSocket key, copy 12.1.5 WPP numeric IDs, or bypass authentication.

## Next engineering

1. Confirm all R176 and R177 protected native CI; fix genuine native build/test regressions.
2. Continue original-client offline and authorized private-only **semantic** discovery of the variant-specific key and handlers; static high-entropy PE / loader imports / byte patterns alone are not mapping evidence.
3. Before any runtime experiment, establish isolated private-only QA configuration **and actual network isolation**, with explicit owner authorization; R173 correctly refuses original protected copies missing `Config.wtf`.
4. Only after original 71240 source key and verified numeric packet semantics, build isolated auth/worldserver and test login, world enter, combat and controller-oriented singleplayer. Keep PR #1 draft and unmerged until approval.

**Owner action:** None required for source-only R177.
