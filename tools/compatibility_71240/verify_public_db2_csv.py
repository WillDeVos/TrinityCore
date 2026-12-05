#!/usr/bin/env python3
"""Public, exact requested-build DB2 CSV acceptance; emits aggregate evidence only.

Does not read local game installations, use authentication, or validate WDC5
binary decompression. The public provider's build attribution is not a
cryptographic attestation of the client's executable or DB2 content hash.
"""
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

BUILD = "12.1.7.71240"
DBD_COMMIT = "7f300e661e8e9d7317a5558e9b1e0007359dcff9"
TABLES = ("GlobalCurve", "SpellDuration", "TraitCurrency", "TraitSystem")
MAX_BYTES = 16 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]


class EvidenceError(ValueError):
    pass


def pinned_tables(root=ROOT):
    directory = root / "tests/compatibility_71240/fixtures"
    out = {}
    for part in (1, 2, 3):
        data = json.loads((directory / f"r166_pinned_dbd_part{part}.json").read_text(encoding="utf-8"))
        for item in data["items"]:
            name = item["table"]
            if name not in TABLES:
                continue
            if name in out or item["clientVersion"] != BUILD or item["publicDbdCommit"] != DBD_COMMIT:
                raise EvidenceError("pinned metadata identity mismatch")
            if item["fieldCount"] != len(item["fields"]):
                raise EvidenceError("pinned metadata field count mismatch")
            out[name] = item
    if set(out) != set(TABLES):
        raise EvidenceError("missing pinned table")
    return out


def column_specs(item):
    fields = list(item["fields"])
    if item["index"] == -1:
        fields = [{"name": "ID", "type": "FT_INT", "size": 1, "signed": False}] + fields
    if any(f["type"] != "FT_INT" or f["size"] != 1 for f in fields):
        raise EvidenceError("unsupported non-scalar schema")
    names = [f["name"] for f in fields]
    if len(set(names)) != len(names) or "ID" not in names:
        raise EvidenceError("invalid pinned schema")
    return fields


def validate_csv(item, payload):
    if not payload or len(payload) > MAX_BYTES:
        raise EvidenceError("empty or oversized response")
    fields = column_specs(item)
    expected = {f["name"]: f for f in fields}
    try:
        stream = io.StringIO(payload.decode("utf-8-sig"), newline="")
        reader = csv.reader(stream, strict=True)
        header = next(reader, None)
        if header is None or len(header) != len(expected) or set(header) != set(expected):
            raise EvidenceError("CSV header differs from pinned exact-build fields")
        ids = set()
        rows = 0
        nonzero = {name: 0 for name in header if name != "ID"}
        for row in reader:
            if len(row) != len(header):
                raise EvidenceError("CSV row width mismatch")
            rows += 1
            for name, value in zip(header, row):
                if not re.fullmatch(r"-?[0-9]{1,10}", value):
                    raise EvidenceError("non-integer scalar field")
                number = int(value)
                signed = expected[name]["signed"]
                minimum, maximum = ((-2**31, 2**31 - 1) if signed else (0, 2**32 - 1))
                if not minimum <= number <= maximum:
                    raise EvidenceError("scalar value outside pinned integer width")
                if name == "ID":
                    if number in ids:
                        raise EvidenceError("duplicate record ID")
                    ids.add(number)
                elif number:
                    nonzero[name] += 1
        if not rows:
            raise EvidenceError("no records returned")
        return {
            "table": item["table"], "requested_build": BUILD,
            "pinned_dbd_layout_hash": item["layoutHash"],
            "csv_sha256": hashlib.sha256(payload).hexdigest(),
            "record_count": rows, "unique_ids": len(ids),
            "columns": len(header), "typed_scalar_reads": rows * len(header),
            "nonzero_count_by_column": nonzero,
            "original_binary_layout_verified": False
        }
    except (UnicodeError, csv.Error) as exc:
        raise EvidenceError("invalid CSV response encoding or format") from exc


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise EvidenceError("redirect refused; exact requested-build URL required")


def fetch_csv(table):
    if table not in TABLES:
        raise EvidenceError("table not allowlisted")
    url = f"https://wago.tools/db2/{table}/csv?build={BUILD}"
    request = urllib.request.Request(url, headers={
        "Accept": "text/csv, text/plain, application/octet-stream",
        "User-Agent": "TrinityCore-71240-public-DB2-compatibility-check/1.0"
    })
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(request, timeout=30) as response:
        if response.status != 200 or response.geturl() != url:
            raise EvidenceError("unexpected HTTP response or source URL")
        if response.headers.get_content_type() not in ("text/csv", "text/plain", "application/csv", "application/octet-stream"):
            raise EvidenceError("response is not CSV")
        payload = response.read(MAX_BYTES + 1)
    return payload


def main():
    specs = pinned_tables()
    results = []
    failures = []
    for name in TABLES:
        try:
            report = validate_csv(specs[name], fetch_csv(name))
            results.append(report)
            print(json.dumps(report, sort_keys=True), flush=True)
        except urllib.error.HTTPError as exc:
            failures.append({"table": name, "reason": f"HTTP {exc.code}"})
        except (EvidenceError, OSError, urllib.error.URLError, TimeoutError) as exc:
            failures.append({"table": name, "reason": str(exc) if isinstance(exc, EvidenceError) else type(exc).__name__})
    print(json.dumps({
        "schema": "tc-71240-public-csv-acceptance-v1",
        "source": "wago.tools", "requested_build": BUILD,
        "accepted_tables": len(results), "requested_tables": len(TABLES),
        "failures": failures,
        "original_executable_verified": False,
        "build_auth_key_verified": False,
        "numeric_opcode_mapping_verified": False,
        "native_wdc5_decoding_verified": False
    }, sort_keys=True), flush=True)
    return 0 if len(results) == len(TABLES) else 1


if __name__ == "__main__":
    sys.exit(main())
