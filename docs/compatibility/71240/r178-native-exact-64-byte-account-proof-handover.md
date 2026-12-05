# R178 — Exact real 64-byte WorldSocket account-key HMAC contract, original 71240

Immutable parent: R177 fbd3f6f9ffcf6046c1bf4768c00dccfabf8270ca. Protected source: engineering/71240-five-db2-runtime-port-20261205, draft PR #1 unmerged and not playable. Target original retail 12.1.7.71240 Win-x64 exclusively. Do not write to the original C: QA or F: vault, installed Blizzard client, DELL, production SQL/accounts, or client network settings.

## Genuine server-source semantic finding

An independent post-R177 review of src/server/game/Server/WorldSocket.cpp::AccountInfo found the real Game.KeyData is std::array<uint8, 64>, loaded by GetBinary<64>() from account.session_key_bnet. R177's new native proof fixture used an artificial 40-byte account session key and the generic helper allowed std::span of arbitrary length. This was a real test fidelity gap. R178 fixes the production helper to require an EXACT std::array<uint8, 64> account session key, preserving exact std::array<uint8, 16> build auth key, and three std::array<uint8, 32> challenges/seeds. No generated key, no auth bypass, no alternate build.

The actual WorldSocket packet class AuthSession::DigestLength is 24 bytes, so server still computes full HMAC-SHA512, checks the first 24 bytes with constant-time CRYPTO_memcmp and refuses missing build/variant or invalid proof. This strengthens the source type contract and makes the native fixture representative.

## Independently derived reproducible known-answer (synthetic only)

Used Python hashlib.sha512 / hmac.new to compute the full proof with:
- 64-byte account session key: bytes 00 through 3f
- 16-byte BUILD KEY (synthetic, NEVER a 71240 client key): bytes a0 through af
- 32-byte local challenge: 00 through 1f
- 32-byte server challenge: 20 through 3f
- 32-byte AuthCheckSeed fixture: 40 through 5f

Full 64-byte HMAC-SHA512:
66f1e53efda4ce71ea639ae479845e2847293d35b8ff31599e55e56088b7a26053cb8ecb9d21e00abcb4f6455a878ec704e2e787af203e8b593f44a4b3776ad4

First 24 bytes (wire digest):
66f1e53efda4ce71ea639ae479845e2847293d35b8ff31599e55e560

Updated real Catch2 native tests/game/WorldSocketAuth.cpp known answer, and five mutations for independent account/build/local/server/seed input changes. Added tests/compatibility_71240/test_r178_worldsocket_session_key_width.py (3 focused source and independent Python crypto checks). This also ensures SQL still contains NO 71240 build_auth_key row fabricated from older builds.

## CI, exact client and next steps

R176 source tests passed 57/57. At the time of R178 development, R176 one macOS plus Windows native runs succeeded, remaining R176 native matrices were still running; R177 two source contract runs passed and native builds were still running. This R178 commit requires independent R178 native CI verification; DO NOT claim green for runs that remain pending.

The real original 71240 Wow.exe SHA256 remains 706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132, and original Wow_loader.dll SHA256 is 6a286736f08f748e70e48c64541d6b88f31462d01d70dfcd9542a0181c93df44. R176 observed ten of eleven loader sections including .text identical to 71319; only .eid differed. These do not identify a build-auth HMAC key or original packet dispatch opcode mapping.

CRITICAL unresolved compatibility blockers: actual 71240 Win-x64 variant 16-byte build_auth_key, independently verified 71240 numeric opcode semantic dispatch, end-to-end isolated login/world/gameplay. Neither a synthetic HMAC known-answer nor shared loader bytes resolve the authentic client evidence. Do not copy 70961 key, set guessed 12.1.5 opcode IDs, change TLS/auth acceptance, use private credentials in logs, or invent packet semantics.

Next owner-independent pass: monitor the remaining native CI and fix actual failures; obtain authentic semantic first-party client evidence if available in a genuinely safe read-only method. Never launch either preserved 71240 copy while R173 private-portal/isolation gate is unresolved. A separate and explicitly authorized isolated environment is required before client runtime observations. Draft PR #1 must remain unmerged.
