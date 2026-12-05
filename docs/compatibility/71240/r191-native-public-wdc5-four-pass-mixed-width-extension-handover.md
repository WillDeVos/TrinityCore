# R191 — Native real public WDC5 4/4 passed; mixed-width record extension

Parent R190 `d9f24784bb8406dc74ccd394f8a0dafab6564124`. Target exact original Retail 12.1.7.71240. Owner client/vault and DELL unchanged; PR #1 remains open draft unmerged.

## Completed native evidence
R190 actual hosted workflow 47567464723 job 145822382589 completed SUCCESS. Actual production DB2FileLoader.cpp, DB2Meta.cpp, metadata, fmt and supporting code compiled and ran; WDC5 binaries fetched from public exact requested-build endpoint. Every field matched sealed R189 public CSV. 1,924 materialized records, 13,866 matched fields; 1,871 physical records and 53 reconstructed SpellDuration copies. Exact public WDC5 digests:
- GlobalCurve 39 rows / 156 fields, 3752002, SHA256 dcac4977f81f38bdf6df38cfd6555dd65545bbe78c1088fae9fd049c90d535bd.
- SpellDuration 390 physical + 53 copies = 443 rows / 2215 fields, 1137828, SHA256 2c936a21df009e6c9319ba2c18d474e8a2ec2a1e568aa55295d0f7d1fd4685cb.
- TraitCurrency 1401 / 11208, 4524216, SHA256 0be7601f9cc5ea54640506d0e61e588dd254ee9be6519ee462760059d6747d0f.
- TraitSystem 41 / 287, 4635649, SHA256 8c754037c3ed380898a892ecfc052b5b1b91dcd7fc70ea70044d32bc36c7e275.

This proves actual native decoding and materialization of these four public version-attributed binaries, including external IDs and copies; no cryptographic comparison to owner installed files. Historical C QA TraitSystem 41/287 independently corroborates aggregate counts.

## R191 executable extension
Extend the real native probe to signed/unsigned 8-, 16-, and 32-bit scalars and fixed arrays, using actual metadata field widths, native typed getters, and byte-wise packed materialization inspection. Retain all original R190 sealed four-table comparison checks. Add an independent pinned DBD integer CSV reference parser and hosted acceptance for CharacterLoadout (1344281/713CE8BB), ChrRacesCreateScreenIcon (4566929/244A3430), UiTextureAtlas (897470/91378408). CharacterLoadout is fully source-integrated; other two are metadata-only, not claimed runtime game stores. Explicit indexed header naming must resolve uniquely, numeric signed ranges are checked, rows encoded as width-limited words, full reference/record equality required. No partial acceptance promotion. Four offline tests cover schema, signed array words, missing column, invalid signed byte and unsigned short overflow; expected source suite 121 tests. New workflow must complete before claiming 7/7. No raw public data persisted to GitHub.

CI initial check: R187 all 8 green; R188 push/PR source, macOS and Windows green, Ubuntu still running; R189 source 117/117 both, public acceptance green, remaining native pending; R190 source both passed, dedicated native acceptance green, other native pending. Official TrinityCore latest still f5a3869bd73be6c35257980b4ec24ba4f927a1c8 (already imported). No new completed compiler failure found.

## Limits and next step
Exact build-auth key and numeric network packet semantics remain unresolved. No original executable access, auth changes, guessing, local client/vault or DELL operations. No protected-file refusal bypassed. Next verify actual mixed-width results and any native failure; expand verified evidence to remaining source-integrated tables using genuine typed string/float/parent handling, not guessed protocol values. **Original 71240 remains not demonstrated playable.**
