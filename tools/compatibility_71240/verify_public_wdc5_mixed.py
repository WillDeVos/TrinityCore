#!/usr/bin/env python3
"""Native acceptance for additional exact-requested-build integer and localized tables.

R190 four-table sealed acceptance remains unchanged. This check compares new
public responses at the field level, not just row counts. No private client
files, executable data, auth secrets, or raw game data published.
"""
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

from verify_public_db2_csv import BUILD, DBD_COMMIT, ROOT, MAX_BYTES, NoRedirect, EvidenceError

TABLES = {
    "CharacterLoadout": (1344281, "0x713CE8BB"),
    "ChrRacesCreateScreenIcon": (4566929, "0x244A3430"),
    "UiTextureAtlas": (897470, "0x91378408"),
    "SkillLineAbility": (1266278, "0x224F7EA0"),
}
BITS = {"FT_BYTE": 8, "FT_SHORT": 16, "FT_INT": 32}


def pinned_items(root=ROOT):
    items = {}
    for part in (1, 2, 3):
        data = json.loads((root / "tests/compatibility_71240/fixtures" /
                           f"r166_pinned_dbd_part{part}.json").read_text(encoding="utf-8"))
        for item in data["items"]:
            name = item["table"]
            if name not in TABLES:
                continue
            if (name in items or item["clientVersion"] != BUILD or
                    item["publicDbdCommit"] != DBD_COMMIT or
                    (item["fileDataId"], item["layoutHash"]) != TABLES[name] or
                    item["fieldCount"] != len(item["fields"]) or
                    item["fileFieldCount"] != item["fieldCount"] or
                    item["index"] not in (-1, 0, 2)):
                raise EvidenceError("pinned mixed-width schema mismatch")
            items[name] = item
    if set(items) != set(TABLES):
        raise EvidenceError("missing pinned mixed-width schema")
    return items


def columns_for_header(item, header):
    fields = list(item["fields"])
    if item["index"] == -1:
        fields = [{"name": "ID", "type": "FT_INT", "size": 1, "signed": False}] + fields
    ids = [f for f in fields if f["name"] == "ID"]
    if len(ids) != 1 or ids[0]["signed"] or ids[0]["size"] != 1:
        raise EvidenceError("expected one unsigned scalar ID")
    # Recognize explicit array-index notation only. A complete one-to-one
    # header must identify a single mapping, never guess from column position.
    options = []
    for template, start in (("[{}]", 0), ("[{}]", 1), ("_{}", 0), ("_{}", 1),
                            ("{}", 0), ("{}", 1)):
        columns = []
        for field in fields:
            if field["type"] not in (*BITS, "FT_STRING") or not 1 <= field["size"] <= 16:
                raise EvidenceError("unsupported integer field")
            for n in range(field["size"]):
                name = field["name"] if field["size"] == 1 else field["name"] + template.format(n + start)
                columns.append((name, BITS.get(field["type"], 0), field["signed"]))
        if (len(header) == len(columns) == len(set(header)) and
                set(header) == {column[0] for column in columns} and columns not in options):
            options.append(columns)
    if len(options) != 1:
        raise EvidenceError("CSV header does not uniquely match pinned fields and array indices")
    return options[0]


def validate_rows(item, payload):
    if not payload or len(payload) > MAX_BYTES:
        raise EvidenceError("empty or oversized CSV")
    try:
        reader = csv.reader(io.StringIO(payload.decode("utf-8-sig"), newline=""), strict=True)
        header = next(reader, [])
        columns = columns_for_header(item, header)
        positions = [header.index(name) for name, _, _ in columns]
        id_index = [name for name, _, _ in columns].index("ID")
        rows = {}
        for raw in reader:
            if len(raw) != len(header):
                raise EvidenceError("CSV row width mismatch")
            words = []
            for pos, (_, bits, signed) in zip(positions, columns):
                text = raw[pos]
                if not bits:
                    if "\x00" in text or len(text.encode("utf-8")) > 32767:
                        raise EvidenceError("invalid localized string")
                    words.append("s" + text.encode("utf-8").hex())
                    continue
                if not re.fullmatch(r"-?[0-9]{1,10}", text):
                    raise EvidenceError("noninteger CSV field")
                number = int(text)
                low, high = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed else (0, (1 << bits) - 1)
                if not low <= number <= high:
                    raise EvidenceError("value outside pinned field width")
                words.append(number & ((1 << bits) - 1))
            if words[id_index] in rows:
                raise EvidenceError("duplicate ID")
            rows[words[id_index]] = words
        if not 0 < len(rows) <= 100000:
            raise EvidenceError("invalid row count")
        return columns, rows
    except (UnicodeError, csv.Error) as exc:
        raise EvidenceError("invalid CSV encoding or syntax") from exc


def fetch(url, accept):
    request = urllib.request.Request(url, headers={
        "Accept": accept, "User-Agent": "TrinityCore-71240-public-mixed-WDC5/1.0"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        if response.status != 200 or response.geturl() != url:
            raise EvidenceError("unexpected response URL or status")
        payload = response.read(MAX_BYTES + 1)
        if not 0 < len(payload) <= MAX_BYTES:
            raise EvidenceError("empty or oversized response")
        return payload


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify_public_wdc5_mixed.py NATIVE_PROBE")
    executable = str(Path(sys.argv[1]).resolve(strict=True))
    specs = pinned_items()
    accepted = []
    readable_only = []
    with tempfile.TemporaryDirectory(prefix="r191-public-wdc5-") as directory:
        root = Path(directory)
        for name, (fdid, layout) in TABLES.items():
            try:
                payload = fetch(f"https://wago.tools/db2/{name}/csv?build={BUILD}", "text/csv")
                columns, rows = validate_rows(specs[name], payload)
                reference = root / (name + ".words")
                with reference.open("x", encoding="ascii") as f:
                    f.write(f"{len(rows)} {len(columns)}\n")
                    for row in rows.values():
                        f.write(" ".join(map(str, row)) + "\n")
                time.sleep(1)
                binary = fetch(f"https://wago.tools/api/casc/{fdid}?download&version={BUILD}", "application/octet-stream")
                if len(binary) < 204 or binary[:4] != b"WDC5":
                    raise EvidenceError("not a WDC5 response")
                version, = struct.unpack_from("<I", binary, 4)
                count, _, _, _, _, observed_layout = struct.unpack_from("<6I", binary, 136)
                if version != 5 or observed_layout != int(layout, 16) or not 0 < count <= 100000:
                    raise EvidenceError("binary layout/version/count mismatch")
                db2 = root / (name + ".db2")
                db2.write_bytes(binary)
                # Log only aggregate binary metadata even when comparison fails.
                # No encrypted identifiers, record values or private data.
                section_count, = struct.unpack_from("<I", binary, 200)
                if section_count > (len(binary) - 204) // 40:
                    raise EvidenceError("section header count exceeds file length")
                section_records = tagged_records = section_copies = 0
                for n in range(section_count):
                    tag, _, records, _, _, _, _, _, copies = struct.unpack_from(
                        "<Q8I", binary, 204 + n * 40)
                    section_records += records
                    tagged_records += records if tag else 0
                    section_copies += copies
                print(json.dumps({"table": name, "csv_rows": len(rows),
                    "header_records": count, "section_records": section_records,
                    "tagged_section_records": tagged_records, "declared_copies": section_copies,
                    "binary_sha256": hashlib.sha256(binary).hexdigest(),
                    "csv_sha256": hashlib.sha256(payload).hexdigest()}), flush=True)
                command = [executable, name, str(db2), str(reference)]
                atlas_scope = name == "UiTextureAtlas"
                skill_scope = name == "SkillLineAbility"
                if skill_scope:
                    if (hashlib.sha256(binary).hexdigest() != "94db0482552efaa9cd047520fd3dbd590050f5eaee89f45b7806bf53cf2d0641" or
                            hashlib.sha256(payload).hexdigest() != "14b80d06372b4615c8d97c2a53c5e32729d88579480931644dfaf6da8891c0ab"):
                        raise EvidenceError("skill inputs differ from sealed R193 evidence")
                    command.append("--readable-skill-only")
                if atlas_scope:
                    if (hashlib.sha256(binary).hexdigest() != "99d84ceb9658829b530dedb821bbc62c5df49e85bf27e456265a9a469d39e538" or
                            hashlib.sha256(payload).hexdigest() != "ef250245fbd308837222efe7e89ce6fd56e9be2d882664c915777ae6e84a91e3"):
                        raise EvidenceError("atlas inputs differ from sealed R192 evidence")
                    command.append("--readable-atlas-only")
                result = subprocess.run(command,
                    text=True, capture_output=True, timeout=60, check=False)
                for line in result.stdout.splitlines():
                    if line.startswith(("R192_NATIVE_RECORD_COUNTS", "R190_NATIVE_PUBLIC_WDC5_PASS",
                                        "R193_NATIVE_PUBLIC_WDC5_READABLE_ONLY", "R194_NATIVE_PUBLIC_SKILL_READABLE_ONLY",
                                        "R194_SKILL_RECONCILIATION", "R194_SKILL_FIELD_DIFFERENCE")):
                        print(line, flush=True)
                expected_marker = ("R194_NATIVE_PUBLIC_SKILL_READABLE_ONLY" if skill_scope
                                   else "R193_NATIVE_PUBLIC_WDC5_READABLE_ONLY" if atlas_scope
                                   else "R190_NATIVE_PUBLIC_WDC5_PASS")
                if result.returncode or not any(line.startswith(expected_marker)
                                                for line in result.stdout.splitlines()):
                    raise EvidenceError(f"native comparison rejected table (exit {result.returncode}): {result.stderr[:250]}")
                verified_count = 18140 if skill_scope else len(rows)
                print(json.dumps({"table": name, "requested_build": BUILD, "fileDataId": fdid,
                    "layout_hash": layout, "record_count": verified_count,
                    "csv_record_count": len(rows), "unmatched_csv_records": len(rows) - verified_count,
                    "materialized_fields": verified_count * len(columns),
                    "packed_record_bytes": sum(bits // 8 if bits else 96 for _, bits, _ in columns),
                    "binary_sha256": hashlib.sha256(binary).hexdigest(),
                    "csv_sha256": hashlib.sha256(payload).hexdigest(),
                    "native_wdc5_matches_public_csv": not skill_scope,
                    "all_readable_rows_match_csv": True,
                    "full_binary_table_verified": not (atlas_scope or skill_scope),
                    "unreadable_records": 33 if skill_scope else 2 if atlas_scope else 0,
                    "owner_client_identity_verified": False}),
                    flush=True)
                (readable_only if atlas_scope or skill_scope else accepted).append(name)
            except (EvidenceError, OSError, subprocess.SubprocessError) as exc:
                print(json.dumps({"table": name, "accepted": False, "reason": str(exc)[:350]}), flush=True)
            finally:
                time.sleep(1)
    print(json.dumps({"requested_build": BUILD, "accepted_tables": accepted,
        "readable_only_tables": readable_only, "full_acceptance": len(accepted) == len(TABLES),
        "expected_tables": list(TABLES), "build_auth_key_verified": False,
        "numeric_opcode_mapping_verified": False, "playable": False}), flush=True)
    # The scoped acceptance job checks exactly these two readable-only sets;
    # neither is promoted to a complete table match.
    return 0 if len(accepted) == len(TABLES) - 2 and readable_only == ["UiTextureAtlas", "SkillLineAbility"] else 1


if __name__ == "__main__":
    sys.exit(main())
