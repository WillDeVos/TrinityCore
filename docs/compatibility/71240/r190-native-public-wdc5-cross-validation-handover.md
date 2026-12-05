# R190 — Real public 71240 CSV evidence and native WDC5 cross-validation

Parent R189 `eba98608e97082c00b63d5dd6e52ba718c530a0c`. Exact target 12.1.7.71240; PR #1 stays draft/unmerged; client/vault and DELL unchanged.

## Verified new result (not queued)
R189 public-data workflow 47566556611 job 145819518469 completed SUCCESS. Actual public exports fetched on 2026-12-05 at 20:39 UTC, full exact requested build, four accepted tables and zero failures:
- GlobalCurve 39 rows / 156 typed fields; SHA256 5f621cb69a609a07ac3fde68f703d36638b5d40960b7d33717fcd84ae77aad18.
- SpellDuration 443 / 2215; SHA256 f9b5bb44486813196dfa2864a8b75c4b37966f85748c102dcd595d24254019e6.
- TraitCurrency 1401 / 11208; SHA256 02f5e4892b505fbd2083175d6aff1d30d2d7de475f76ce3be699606412d86599.
- TraitSystem 41 / 287; SHA256 08758b0a0738318b49fa0128ac74afcffcf428ec78dd9944d4eb3f191ee55bae.
Total 1924 records / 13866 scalar fields. TraitSystem matches the historical owner C QA read aggregate; this is corroboration, not byte identity. Actual R189 source jobs 145819517935 and 145819534936 passed 117/117 each. R187 Windows/macOS push and PR green, Ubuntu still running at initial check. R188 macOS both green, Windows/Ubuntu running. R189 native still running. No newly completed native failure observed.

## Substantive native binary evidence pipeline
Community documented public versioned CASC endpoint: https://github.com/openmap-world/openmap/blob/main/docs/development.md and https://pypi.org/project/wago-api/. New script `verify_public_wdc5_native.py` obtains only the four allowlisted DB2s via https://wago.tools/api/casc/{FileDataID}?download&version=12.1.7.71240. It checks WDC5 magic, version, exact pinned layout, bounded payload and reference CSV digest/count from actual R189 logs; no redirects, no latest build fallback. Compare full records with real `DB2FileLoader.cpp`, `DB2Meta.cpp` and actual fork `DB2Metadata.h`, including typed field reads, materialization and copies; separate standalone logging/assert adapter preserves fatal assertions. No source changes to auth, network opcodes or SQL. Real native file decode not yet claimed until new hosted workflow completes. All raw data held only in runner temp and not uploaded; logs aggregate counts/digests only. Public service attribution is not independently cryptographically bound to owner installation. No executable access or protected-file refusal bypass.

Next verify actual R190 native public WDC5 run and fix real compile/decode failures, check ongoing R187–R190 CI, keep exact target and prioritize source-supported compatibility. Authentication key and genuine numeric network opcode semantics still unresolved; original client is NOT verified playable. No change to owner hosts.
