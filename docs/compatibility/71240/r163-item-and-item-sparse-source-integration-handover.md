# R163 — Real Item and ItemSparse 71240 hotfix/DB2 integration

**Immutable continuation of R162** `e5230deb95274787a7134fbe4614e5ed48004410`. 13 of the 26 independently identified original Retail **12.1.7.71240** DB2 mismatch tables now have actual five-surface first-party TrinityCore source changes: DB2Metadata.h, DB2LoadInfo.h, DB2Structure.h, hotfix prepared statements, and base SQL. Source tests updated for thirteen tables. No merge/deployment of branch `engineering/71240-five-db2-runtime-port-20261205`.

**Item**: Layout 996192AA → 9A2A4834, insert signed 32-bit `ItemPetFoodID` after `SheatheType`. Rename the **same existing unsigned byte** `Unknown1200` to public-build `AmmunitionType`, without adding a spurious byte; reconcile flattened fields, SQL and prepared statement.

**ItemSparse**: Layout 1C17D17F → 6FCC3191, append unsigned byte `AmmunitionType` after `OverallQualityID`; record and SQL/load info column count 103 → 104, metadata 67 → 68. Existing first-party `AllowableRace` field name already agrees with public 71240 definition, no unrelated rename.

Automated source regression now checks thirteen table hashes, sizes/counts, record field types, SQL and actual prepared SELECT ordering, plus assertions against stale `Unknown1200` references. Preview-only ALTER statements appended to `docs/compatibility/71240/qa-only-hotfix-migration.sql`; no SQL execution.

**Remaining 13 layout mismatches (from original R158)**: AreaPOIState, Cfg_Regions, ChrRacesCreateScreenIcon, CreatureDifficulty, GroupFinderActivity, HouseExteriorWmoData, ItemPetFood, LightData, LightParams, Locale, SkillLineAbility, UiModelSceneActor, UiTextureAtlas.

**Still NOT PLAYABLE**: genuine 12.1.7.71240 WorldSocket authentication secret derivation and original opcode mappings unknown. Need actual MSVC build, WDC5 record decoder testing with permissible exact build data, QA hotfix schema and isolated client login/character/world runtime acceptance. Never spoof or downgrade, disable TLS validation, merge to public main, write DELL or original client without explicit separately scoped approval. Source-contract pass alone does not prove native ABI or gameplay.
