# R180 — Native session/traffic-key derivation, immutable 71240 boundary

Parent: R179 commit `482e337ad983821edcfa9d23dde546132a0268d2`. Target is **only original Blizzard WoW Retail Win-x64 12.1.7.71240**. Source branch `engineering/71240-five-db2-runtime-port-20261205`; PR #1 remains draft, unmerged.

## What was actually changed

Production `WorldSocket::HandleAuthSessionCallback` previously performed a 64-byte account-key SHA512, HMAC-SHA512 (server challenge **before** local challenge), a SHA512 half-key mixer, and truncated the resulting session to **40 bytes**. It then calculated the 32-byte traffic encryption key by HMAC-SHA512(sessionKey, local challenge || server challenge || EncryptionKeySeed). The instance continuation callback performed the same encryption-key schedule.

R180 extracts this *actual existing production* flow into typed `WorldSocketAuth::DeriveSessionKey` and `WorldSocketAuth::DeriveEncryptionKey`, uses the two helpers in both primary and continued real callbacks, and preserves input order and cryptographic algorithm. The native Catch2 suite now independently checks 40-byte session-key, 32-byte primary encryption-key and 32-byte continued-session encryption-key synthetic known-answer vectors, plus six altered-input cases. Python source contract verifies independent hashlib/HMAC vectors and both real callback callsites. This matters because a wrong packet encryption key prevents interpreting any subsequent numeric CMSG even if authentic opcode IDs later become known.

Independent entirely synthetic reference vectors:
- SessionKey (40 bytes): `47576c55f42c5cda5132d74835c533ceeeb1e9877bf088ffeffe2e61a6a47b400f53ceccedb93e22`
- Primary traffic encryption (32 bytes): `04dadb274620fb68127a98ba933d2b883e6749604827fa1a519907897967f5e6`
- Continued socket traffic encryption, 40-byte synthetic derived key 00..27 (32 bytes): `0eb86fce54a5d539b494f0afaeffbc0027584343e7ba500989172104d95dcd54`

Synthetic inputs: account 00..3f, client 00..1f, server 20..3f, session seed 40..5f, encryption seed 60..7f. These are **not a real player, Blizzard key or original 71240 key**. All secrets and client data remain out of repo.

## CI, evidence and restrictions

R177 push and PR source, Windows, macOS, Ubuntu jobs were all green on subsequent verification. R178 PR all green, Windows/macOS push green with Ubuntu push still compiling at last pre-commit check. R179 both source-contract workflows green at 63/63 while native Windows/Ubuntu/macOS runs were still building at last pre-commit check. Recheck all exact job conclusions; do not mark any in-progress build green. R180 native CI needs fresh independent verification.

Public repo/code evidence search (TrinityCore and WowPacketParser, plus public `71240` source searches) yielded **no independently attested exact 71240 build_auth_key** and **no independently linked 71240 numeric opcode -> client handler semantics**. The baseline `Opcodes.h` values belong to TrinityCore's historical 70961 and must never be treated as 71240. Real target `Wow.exe` SHA256: `706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132`. Historical 70961 reuse, SQL key fabrication, synthetic login, HMAC bypass, replayed packet IDs, or downgrade are all prohibited.

**Not playable**: R180 is verified server-side protocol engineering, not real original-client proof. No original client launch, memory/packet interception, authentication live testing, network rerouting, or database mutation. Preserve LENOVO C: QA, F: client vault, installed Blizzard retail and DELL unchanged. Keep PR #1 draft/unmerged; never deploy.

## Next engineering action

1. Recheck R177/R178/R179 and R180 native CI; fix *actual* compiler/link/test failures.
2. Seek original 71240 client executable exact-code evidence for 16-byte variant-specific build authentication key and numeric CMSG/SMSG handler IDs using source- and digest-verified method, not historical extrapolation; original on-disk main .text was previously measured at entropy 7.9998 and loader .eid protected, so static string scanning is not sufficient.
3. Only a separately authorized private-network QA run that passes R173 portal **and network isolation** gates can establish actual client proof; do not change protected installed clients/vault or DELL in its absence.
