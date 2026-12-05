# R161 — Source-integrated DB2 port for exact WoW Retail 12.1.7.71240

Branch `engineering/71240-five-db2-runtime-port-20261205` from pinned first-party TrinityCore `2ce3ec2216f642850f1aa6c9a7a93c99f07666e9`. **UNMERGED, NOT RELEASED, NOT PLAYABLE**. Source changes are in actual TrinityCore generated definition surfaces, not just external standalone fixtures. Existing game installation, vault, DELL server, hotfix databases and accounts were not touched.

Five independently pinned exact-build DB2 layouts integrated coherently in **DB2Metadata.h + DB2LoadInfo.h + DB2Structure.h + HotfixDatabase.cpp + hotfixes_database.sql**:

- GlobalCurve: 0xBED3B583 → 0x1DC57BDD; inserted `Subtype` at 2/3 in metadata/load projection; SQL matches
- NameGen: 0x3CA45193 → 0x584300FA; inserted `NameType` at 3/4 in metadata/load projection; SQL matches
- SpellDuration: 0xA931BD2B → 0x4FDF0951; inserted `DurationPerLevel` at 1/2 in metadata/load projection; SQL matches
- TraitCurrencySource: 0x3FE6D68D → 0x4C49B6AA; inserted `SuperDistrictSetID` at 8/8 in metadata/load projection; SQL matches
- TraitSystem: 0x495EE552 → 0xC42D9A70; inserted `SpecializationID` at 6/6 in metadata/load projection; SQL matches

The manual SQL migration preview is in `docs/compatibility/71240/qa-only-hotfix-migration.sql`. Do **not** apply to DELL or any existing database. The source regression is `tests/compatibility_71240/test_r161_five_db2_source_contract.py` and checks all five load projections, record fields, metadata count/hash, base hotfix columns, and prepared SELECT projection. Source-only invariant checks also passed before the commit. This does not constitute a native C++ build or WDC5 record-loading test.

**NEXT ACTUAL BLOCKERS:** another 21 layout mismatches (26 total identified by R158, 5 addressed here); authenticate original 71240 WorldSocket with genuine build-specific evidence; obtain and verify original client packet opcode mappings (do not reuse old numeric mappings); run a native MSVC Worldserver build and WDC5/real data QA before isolated login/gameplay acceptance. Do not spoof build, weaken TLS/account authentication, or falsely claim playable. Move source work forward incrementally, keep upstream fixes upstream-only where reusable. All merges and DELL deployment require separate approval.
