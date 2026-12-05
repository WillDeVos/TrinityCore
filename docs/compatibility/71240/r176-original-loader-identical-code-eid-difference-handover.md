# R176 — Genuine original 71240 loader PE comparative authentication/opcode provenance

**Immutable continuation of R175** `115f618eb72b1bea79c93de417ad304a8457dfb1`. Target is only owner-preserved, original WoW Retail **12.1.7.71240 Win-x64**, on protected branch `engineering/71240-five-db2-runtime-port-20261205`, draft PR #1. **Do not merge, launch client, change vault, operate DELL, or change auth/SQL/opcode tables.**

## Completed R175 CI

Independently checked **all eight** R175 commit workflow runs: two Windows x64, two Ubuntu x64 (three compiler configurations each), two macOS arm64, and two dedicated 71240 Python contract runs all **completed success**. Prior R175's second source contract run passed **44 tests** (source-contract + R174/R175 provenance); no native failures remained.

## New genuine owner-host read-only evidence

Examined the actual original QA `_retail_/Wow.exe` (SHA256 `706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132`) with non-elevated, in-memory-only Python on LENOVO. The client imports **one DLL** `Wow_loader.dll`, with exactly one imported function. The `Wow.exe` `.text` section measured 7.9998/8 entropy, so prior random raw opcode hits are not semantic handler evidence.

The previously overlooked **original 71240 `Wow_loader.dll`** exists beside the QA executable: **41,035,472 bytes**, SHA256 `6a286736f08f748e70e48c64541d6b88f31462d01d70dfcd9542a0181c93df44`. It has a real native Win64 PE `.text` section of 33,525,248 bytes, entropy approximately 7.1669/8, imports Win32 networking/crypto/system APIs, and a single ordinal-only export. It is not automatically an opcode or auth implementation: imports alone cannot identify call semantics.

Examined the separately SHA-pinned 71319 official installed **negative-control loader**, SHA256 `728e0d883bb187413dbf1c793a7564f83ba3adeac6b146d9f83fb5ef17103c77`, against the 71240 loader. **10 out of 11 file-backed sections were byte-for-byte identical** (`.text`, `.rdata`, `.data`, `.pdata`, `.eidsig`, `.gxfg`, `.tls`, `_RDATA`, `.rsrc`, `.reloc`). Their exact section hashes matched. Only `.eid` differed:

- Original 71240 loader: `.eid` size **6,074,368 bytes**
- 71319 control loader: `.eid` size **6,073,344 bytes**
- **4,147,500** differing aligned positions/extra bytes by the whole-section comparison.
- It is **not proven** that `.eid` is a key store, opcode data, or code. In particular, identical shared `.text` does **not** prove auth keys absent: runtime-derived or separately encoded information may exist.

**No client was launched, no PID opened, no TLS/packet sniffer used, no memory dumped, no game or network configuration modified.** The active LENOVO developer workers, original C: QA and F: vault, installed 71319 client and DELL remained untouched.

## Real new repository source and synthetic QA

Added `tools/compatibility_71240/compare_original_71240_loader.py`: a standard-library, fail-closed read-only original client **and loader** evidence gate. Pins all five independently observed SHA256 identities (original executable, exact `.build.info`, original 71240 loader, control 71319 executable and control loader); re-reads on-disk files to verify; parses Win-x64 PE32+ section tables with positive bounds, names, duplicates and overlap validation; checks all file-backed section bytes across both loader builds; reports only section sizes, equality/difference counts and hashes. Explicit status `GENUINE_PE_PROVENANCE_NOT_AUTH_OR_OPCODE_EVIDENCE`; never prints file contents, keys, secrets, absolute paths or bytes.

Added `tests/compatibility_71240/test_r176_loader_pe_provenance.py`: 12 synthetic-only cases (no Blizzard binaries) for exact vs differing sections, absent/malformed build identity, SHA mismatch, damaged PE headers, duplicate section names, overlapping/overrunning file sections, arbitrary non-`.eid` change, and refusal to accept synthetic images under genuine pinned hashes.

R176 CI must be checked independently for this commit. All native source code packet IDs, TLS/HMAC settings, SQL build auth rows and original GameDB are **unchanged**.

## Critical conclusion and next real compatibility milestone

Authentic Win-x64 71240 `build_auth_key` 16-byte variant, exact original packet opcode mapping and working login/world remain **unverified**. The cleanly shared `Wow_loader.dll` static code cannot, by itself, distinguish these builds. Prior R175 showed **58/59** long opcode-like 71240 `.rdata` runs are identical in 71319, and a 47-word unmatched stride sequence is not handler proof. **Do not repurpose that run as opcode evidence.**

For next work prioritize an **independent semantic source** of the original 71240 client key and handler map. Investigate verifiable build-specific behavior in a sandboxed private-network-only instance *only with separate owner approval* and verified external isolation; R173 correctly refuses startup without a private portal and portal alone cannot guarantee isolation. Before that, use safely rechecked upstream first-party changes, non-executing PE provenance and signed/offline IDA/Ghidra xref evidence if trustworthy. Do not copy previous build's auth key, patch/disable HMAC, guess packet IDs, spoof build or merge PR #1.

**Owner action now:** None. For this read-only source contribution no manual steps, no deployment, no DELL changes, no game launch or network access.
