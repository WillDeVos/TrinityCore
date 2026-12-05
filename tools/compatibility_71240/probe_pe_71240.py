#!/usr/bin/env python3
"""Read-only, fail-closed PE constant inventory for exact retail 12.1.7.71240.

No WoW process, packet sniffing, keys in output, executable patching, or network.
Four-byte historical opcode matches are *not* proof of packet dispatch semantics.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from inspect_retail71240 import inspect, InspectionError

SCHEMA = "tc-retail-71240-static-binary-inventory-v1"
HISTORICAL_WPP_70340 = {
    "CMSG_AUTH_SESSION": 0x440001,
    "SMSG_AUTH_CHALLENGE": 0x4C0000,
    "CMSG_PING": 0x440006,
    "SMSG_PONG": 0x4C0009,
    "CMSG_PLAYER_LOGIN": 0x430016,
    "SMSG_AUTH_RESPONSE": 0x450001,
}
# Published TrinityCore *older build* rows. Never interpret a found 70961
# byte sequence as a verified 71240 game authentication key.
OLD_WIN_X64_SIGNATURES = {
    "70961-Win-x64-WoW": "162AFD0D470E2AF6B534C61C44829451",
    "70961-Win-x64-WoWC": "D45C544B3E137934D10B00FE3C59FF2C",
}
SECTIONS_TO_REPORT = {".text", ".rdata", ".data"}
HASH_RE = re.compile(r"[0-9a-f]{64}\Z")


def pe_sections(raw):
    """Parse only on-disk COFF section ranges; reject malformed/overlapping ranges."""
    if len(raw) < 64 or raw[:2] != b"MZ":
        raise InspectionError("not a PE file")
    peoff = struct.unpack_from("<I", raw, 60)[0]
    if peoff + 24 > len(raw) or raw[peoff:peoff + 4] != b"PE\x00\x00":
        raise InspectionError("bad PE header")
    machine, count = struct.unpack_from("<HH", raw, peoff + 4)
    optional_size = struct.unpack_from("<H", raw, peoff + 20)[0]
    opt_start = peoff + 24
    section_start = opt_start + optional_size
    if machine != 0x8664 or optional_size < 2 or opt_start + 2 > len(raw) \
            or struct.unpack_from("<H", raw, opt_start)[0] != 0x20B:
        raise InspectionError("not Windows x64 PE32+")
    if not 1 <= count <= 96 or section_start + count * 40 > len(raw):
        raise InspectionError("invalid PE section table")

    result = {}
    ranges = []
    for i in range(count):
        pos = section_start + i * 40
        name = raw[pos:pos + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        size, start = struct.unpack_from("<II", raw, pos + 16)
        if not size:
            continue
        if start < section_start + count * 40 or start > len(raw) \
                or size > len(raw) - start:
            raise InspectionError("PE section outside file")
        ranges.append((start, start + size))
        if name in SECTIONS_TO_REPORT:
            if name in result:
                raise InspectionError("duplicate inspected PE section name")
            result[name] = (start, raw[start:start + size])
    ordered = sorted(ranges)
    if any(ordered[i][1] > ordered[i + 1][0] for i in range(len(ordered) - 1)):
        raise InspectionError("overlapping PE section data")
    if not result:
        raise InspectionError("no inspectable PE data sections")
    return result


def probe(executable, build_info, expected_sha256):
    if not isinstance(expected_sha256, str) or not HASH_RE.fullmatch(expected_sha256):
        raise InspectionError("explicit lower-case expected 71240 executable SHA-256 required")
    evidence = inspect(executable, build_info)
    if evidence["binary_sha256"] != expected_sha256:
        raise InspectionError("original 71240 binary fingerprint mismatch")

    raw = Path(executable).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise InspectionError("binary changed during read")
    sections = pe_sections(raw)
    hits = {}
    for symbol, opcode in HISTORICAL_WPP_70340.items():
        pattern = opcode.to_bytes(4, "little")
        hits[symbol] = {name: data.count(pattern) for name, (_, data) in sorted(sections.items())}
    old_signature_counts = {}
    for label, hexvalue in OLD_WIN_X64_SIGNATURES.items():
        pattern = bytes.fromhex(hexvalue)
        old_signature_counts[label] = {
            "forward": raw.count(pattern),
            "reversed": raw.count(pattern[::-1])
        }
    return {
        "schema": SCHEMA,
        "build": "12.1.7.71240",
        "binary_sha256": expected_sha256,
        "build_info_sha256": evidence["build_info_sha256"],
        "binary_size": len(raw),
        "architecture": evidence["platform_arch"],
        "sections": {name: {"raw_offset": start, "bytes": len(data)}
                     for name, (start, data) in sorted(sections.items())},
        "historical_70340_WPP_raw_opcode_pattern_counts": hits,
        "historical_70961_key_byte_pattern_counts": old_signature_counts,
        "no_client_execution": True,
        "no_client_modification": True,
        "auth_key_verified": False,
        "opcodes_verified": False,
        "warning": "Raw byte occurrence counts and absence of old key bytes do not identify cryptographic keys or 71240 packet dispatch opcodes."
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--build-info", required=True, type=Path)
    parser.add_argument("--expected-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        report = probe(args.exe, args.build_info, args.expected_sha256)
    except (InspectionError, OSError, UnicodeError, struct.error):
        print("INSPECTION_REFUSED: unsafe/mismatched PE or build information", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
