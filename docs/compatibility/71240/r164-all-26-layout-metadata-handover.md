# R164 — Exact 12.1.7.71240 metadata for all 26 publicly identified layout mismatches

From owner TrinityCore source branch `engineering/71240-five-db2-runtime-port-20261205`, parent source commit `cc0dfedd07e78b9f004185740bab5d10c7c6a862`. **PRIVATE-SERVER DEV; UNMERGED, NOT PLAYABLE**.

The previous R163 has 13 original DB2 tables fully integrated across metadata, load info, record structures, prepared hotfix SELECTs, and base hotfix SQL. R164 adds the other 13 independently identified `DB2Metadata.h` definitions at native declaration level ONLY, including exact layout hashes, full field sequences, array extents, signs, parent offsets and inline/noninline ID representation.

- Real metadata-only targets: AreaPOIState, Cfg_Regions, ChrRacesCreateScreenIcon, CreatureDifficulty, GroupFinderActivity, HouseExteriorWmoData, ItemPetFood, LightData, LightParams, Locale, SkillLineAbility, UiModelSceneActor, UiTextureAtlas.
- Source assertions against the pinned 12.1.7.71240 public DBD definitions include all 199 materialized field descriptors and 13 layout hashes.
- Inline/noninline ID transitions: GroupFinderActivity, ItemPetFood, LightData and Locale. Relation-offset transitions: AreaPOIState, CreatureDifficulty, LightData.
- Distinct new field layouts: LightData adds 15 original exact build fields AND gains an inline ID; LightParams adds seven fields; other insertions include the SkillLineAbility two-element 32-bit array.

The new metadata source regression `tests/compatibility_71240/test_r164_remaining_metadata_71240.py` compares exact unsigned/signed types, array extents, hash/count/index/parent and FileDataIds on actual first-party source. No Worldserver native build/real 71240 WDC5 record data were tested by this commit; CI will run only after GitHub triggers. **Do not mistake 26/26 source metadata for 26/26 runtime integration.** Only 13 currently have first-party DB2LoadInfo, corresponding C++ record structures, prepared hotfix statement and SQL changes. Additional thirteen exist as metadata only because current TrinityCore does not expose matching loader/data structures.

**Playability remains blocked** by the genuine 12.1.7.71240 WorldSocket authentication secret and original opcode mapping, authentic WDC5 test records, full first-party QA native build and isolated client login/character/world tests. Existing DELL, client vault, accounts, SQL, protected issue/PR remain untouched. No merge, no deployment, no TLS/version/auth bypass. Keep exact installed build; upstream generic fixes only if proven.
