#!/usr/bin/env python3
"""Read-only, offline provenance preflight for an authorized retail 12.1.7.71240 PE.
No execution, disassembly, keys, memory reads, network, or game-directory writes.
The resulting fingerprint is NOT proof of a WorldSocket auth key or an opcode.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

TARGET = "12.1.7.71240"
SCHEMA = "tc-retail-71240-client-provenance-v1"


class InspectionError(ValueError):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_pe_identity(path):
    """Read just PE headers to establish machine type; don't run the program."""
    path = Path(path)
    with path.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise InspectionError("not a Windows PE: missing DOS header")
        pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
        if pe_offset < 64 or pe_offset > path.stat().st_size - 26:
            raise InspectionError("invalid PE offset")
        stream.seek(pe_offset)
        pe = stream.read(26)
    if len(pe) != 26 or pe[:4] != b"PE\x00\x00":
        raise InspectionError("missing PE signature")
    machine = struct.unpack_from("<H", pe, 4)[0]
    magic = struct.unpack_from("<H", pe, 24)[0]
    if machine != 0x8664 or magic != 0x20B:
        raise InspectionError("expected Windows x64 PE32+ executable")
    return "Win-x64"


def read_build_info_version(path):
    """Parse Blizzard's pipe-delimited build-info table without exporting its rows."""
    with Path(path).open("r", encoding="utf-8-sig", newline="") as stream:
        rows = csv.reader(stream, delimiter="|")
        header = next(rows, [])
        fields = [value.split("!", 1)[0].strip().lower() for value in header]
        try:
            product_index = fields.index("product")
            version_index = fields.index("version")
        except ValueError as exc:
            raise InspectionError("build-info missing Product or Version columns") from exc
        versions = set()
        for row in rows:
            if len(row) <= max(product_index, version_index):
                continue
            if row[product_index].strip().lower() == "wow":
                versions.add(row[version_index].strip())
    if not versions:
        raise InspectionError("no retail wow product row in build-info")
    if len(versions) != 1:
        raise InspectionError("ambiguous retail wow product versions")
    return versions.pop()


def inspect(executable, build_info):
    executable = Path(executable)
    build_info = Path(build_info)
    if not executable.is_file() or not build_info.is_file():
        raise InspectionError("explicit executable and build-info must be existing files")
    if executable.name.lower() != "wow.exe":
        raise InspectionError("expected the original Wow.exe filename")
    platform = read_pe_identity(executable)
    version = read_build_info_version(build_info)
    if version != TARGET:
        raise InspectionError("build-info retail product is not the exact required 12.1.7.71240")
    return {
        "schema": SCHEMA,
        "build": TARGET,
        "platform_arch": platform,
        "binary_name": "Wow.exe",
        "binary_size": executable.stat().st_size,
        "binary_sha256": sha256_file(executable),
        "build_info_sha256": sha256_file(build_info),
        "build_info_exact_retail_version": True,
        "method": "offline-read-only-PE-and-build-info",
        "authentication_key_verified": False,
        "opcode_mapping_verified": False,
        "original_client_executed": False
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path, help="Existing exact-build Wow.exe; never launched")
    parser.add_argument("--build-info", required=True, type=Path, help="Existing Blizzard .build.info metadata")
    args = parser.parse_args(argv)
    try:
        result = inspect(args.exe, args.build_info)
    except (InspectionError, OSError, UnicodeError) as exc:
        # Error is deliberately generic; never output local absolute paths or file contents.
        print("INSPECTION_REFUSED: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
