# R168 — Native WDC5 single-record decode and materialization regression

Parent R167: `edc12da3a732eee4229f53bc026f9a223c0258c4`. Exact original target remains **retail 12.1.7.71240**. This changes only first-party Catch2 test coverage, not the original client, data or server.

New `tests/common/DB2FileLoader.cpp` fixture variant synthesizes an in-memory WDC5 file with one authentic-format *synthetic* record: packed header, section header, field entry, 24-byte column metadata and unsigned 32-bit inline ID. Calls the actual production `DB2FileLoader::Load` and checks `GetRecordCount`, `GetRecord(0)`, `GetId`, `GetUInt32` and `AutoProduceData` record/index materialization. R167 fail-closed invalid declared-length tests are preserved. No raw client files, private strings or packet data are used.

This is a new native **test definition**, NOT an assertion that the native pipeline test has passed. GitHub Windows, Ubuntu and macOS CI for R167 was still queued at the time of this change; native CI for R168 must be verified before trusting test results. No synthetic evidence should be described as original WoW 71240 DB2 validation.

Next engineer: first check newest CI; fix genuine compile/tests failures. Then prioritize private/legitimate original 71240 WDC5 record evidence and the exact Win-x64 build auth key and numeric client opcode mapping. Keep fail-closed HMAC, supported client version, draft PR #1 unmerged and owner LENOVO/DELL original installations unchanged. **No need to launch the client yet**; notify only when a specific reviewed and tested read-only, sanitized capture procedure is ready.
