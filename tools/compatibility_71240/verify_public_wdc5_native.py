#!/usr/bin/env python3
"""Compare public version-pinned raw WDC5 files with the R189 public CSV evidence.

Four known DB2 IDs only; no protected executables, local client, keys, or login.
Downloads are temporary and no raw data is published.
"""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

from verify_public_db2_csv import (BUILD, TABLES, MAX_BYTES, NoRedirect, EvidenceError,
                                   pinned_tables, column_specs, validate_csv, fetch_csv)

EXPECTED = {
    "GlobalCurve": (3752002, 39, "5f621cb69a609a07ac3fde68f703d36638b5d40960b7d33717fcd84ae77aad18"),
    "SpellDuration": (1137828, 443, "f9b5bb44486813196dfa2864a8b75c4b37966f85748c102dcd595d24254019e6"),
    "TraitCurrency": (4524216, 1401, "02f5e4892b505fbd2083175d6aff1d30d2d7de475f76ce3be699606412d86599"),
    "TraitSystem": (4635649, 41, "08758b0a0738318b49fa0128ac74afcffcf428ec78dd9944d4eb3f191ee55bae"),
}


def fetch_wdc5(item):
    fdid, _, _ = EXPECTED[item["table"]]
    if item["fileDataId"] != fdid:
        raise EvidenceError("FileDataID differs from pinned public schema")
    url = f"https://wago.tools/api/casc/{fdid}?download&version={BUILD}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/octet-stream",
        "User-Agent": "TrinityCore-71240-public-WDC5-acceptance/1.0"
    })
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        if response.status != 200 or response.geturl() != url:
            raise EvidenceError("unexpected binary response URL or status")
        payload = response.read(MAX_BYTES + 1)
    if not 204 <= len(payload) <= MAX_BYTES or payload[:4] != b"WDC5":
        raise EvidenceError("not a bounded WDC5 binary response")
    version, = struct.unpack_from("<I", payload, 4)
    count, _, _, _, _, layout = struct.unpack_from("<6I", payload, 136)
    if version != 5 or layout != int(item["layoutHash"], 16) or not 0 < count <= 100000:
        raise EvidenceError("binary version/layout/count mismatch")
    return payload


def prepare_reference(item, payload, output):
    report = validate_csv(item, payload)
    _, count, digest = EXPECTED[item["table"]]
    if report["record_count"] != count or report["csv_sha256"] != digest:
        raise EvidenceError("public CSV no longer matches R189 sealed response")
    names = [f["name"] for f in column_specs(item)]
    rows = csv.DictReader(io.StringIO(payload.decode("utf-8-sig"), newline=""))
    with output.open("x", encoding="ascii") as f:
        f.write(f"{count} {len(names)}\n")
        for row in rows:
            f.write(" ".join(str(int(row[name]) & 0xFFFFFFFF) for name in names) + "\n")
    return report


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify_public_wdc5_native.py NATIVE_PROBE")
    executable = str(Path(sys.argv[1]).resolve(strict=True))
    specs = pinned_tables()
    results = []
    with tempfile.TemporaryDirectory(prefix="r190-public-wdc5-") as directory:
        root = Path(directory)
        for name in TABLES:
            item = specs[name]
            try:
                payload = fetch_csv(name)
                reference = root / (name + ".words")
                report = prepare_reference(item, payload, reference)
                time.sleep(1)
                binary = fetch_wdc5(item)
                db2 = root / (name + ".db2")
                db2.write_bytes(binary)
                result = subprocess.run([executable, name, str(db2), str(reference)],
                    text=True, capture_output=True, timeout=60, check=False)
                if result.returncode or not any(line.startswith("R190_NATIVE_PUBLIC_WDC5_PASS")
                                                for line in result.stdout.splitlines()):
                    raise EvidenceError(f"native loader rejected table (exit {result.returncode}); {result.stderr[:250]}")
                print(result.stdout.strip(), flush=True)
                evidence = {"table": name, "requested_build": BUILD, "fileDataId": item["fileDataId"],
                    "binary_sha256": hashlib.sha256(binary).hexdigest(),
                    "csv_sha256": report["csv_sha256"], "record_count": report["record_count"],
                    "materialized_fields": report["typed_scalar_reads"],
                    "native_wdc5_matches_public_csv": True, "owner_client_identity_verified": False}
                print(json.dumps(evidence, sort_keys=True), flush=True)
                results.append(name)
            except (EvidenceError, OSError, subprocess.SubprocessError) as exc:
                print(json.dumps({"table": name, "accepted": False, "reason": str(exc)[:350]}), flush=True)
            finally:
                time.sleep(1)
    print(json.dumps({"requested_build": BUILD, "accepted_tables": results,
        "expected_tables": list(TABLES), "build_auth_key_verified": False,
        "numeric_opcode_mapping_verified": False, "playable": False}), flush=True)
    return 0 if len(results) == len(TABLES) else 1


if __name__ == "__main__":
    sys.exit(main())
