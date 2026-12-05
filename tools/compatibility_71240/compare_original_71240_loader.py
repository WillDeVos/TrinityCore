#!/usr/bin/env python3
"""Read-only, original-build 71240 loader/PE section comparative provenance.

Finds which file-backed bytes actually differ from the installed 71319
negative control. A difference does NOT identify authentication keys, opcode
dispatch tables or executable code semantics. No client/process execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from inspect_retail71240 import inspect, InspectionError

ORIGINAL_EXE_SHA = "706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132"
ORIGINAL_INFO_SHA = "d3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7"
ORIGINAL_LOADER_SHA = "6a286736f08f748e70e48c64541d6b88f31462d01d70dfcd9542a0181c93df44"
CONTROL_EXE_SHA = "0677a46bedbde45dc31826399b4e4e7abed7371bf5b97afc9659ee21e09fc7a4"
CONTROL_LOADER_SHA = "728e0d883bb187413dbf1c793a7564f83ba3adeac6b146d9f83fb5ef17103c77"
SCHEMA = "tc-retail-71240-loader-section-provenance-v1"
DEFAULT_PINS = (ORIGINAL_EXE_SHA, ORIGINAL_INFO_SHA, ORIGINAL_LOADER_SHA,
                CONTROL_EXE_SHA, CONTROL_LOADER_SHA)


class EvidenceRefused(ValueError):
    pass


def read_sections(raw, *, require_loader_eid=True):
    """Return bounded PE32+ raw sections, rejecting ambiguous/overlapping ranges."""
    if len(raw) < 64 or raw[:2] != b"MZ":
        raise EvidenceRefused("not PE")
    pe = struct.unpack_from("<I", raw, 60)[0]
    if pe < 64 or pe + 26 > len(raw) or raw[pe:pe + 4] != b"PE\x00\x00":
        raise EvidenceRefused("bad PE header")
    machine, count = struct.unpack_from("<HH", raw, pe + 4)
    optional_size = struct.unpack_from("<H", raw, pe + 20)[0]
    opt_start, table = pe + 24, pe + 24 + optional_size
    if machine != 0x8664 or optional_size < 2 or opt_start + 2 > len(raw):
        raise EvidenceRefused("not Win-x64 PE")
    if struct.unpack_from("<H", raw, opt_start)[0] != 0x20B:
        raise EvidenceRefused("not PE32+")
    if not 1 <= count <= 96 or table + count * 40 > len(raw):
        raise EvidenceRefused("bad section table")
    result, spans = {}, []
    for i in range(count):
        at = table + 40 * i
        name_raw = raw[at:at + 8].split(b"\0", 1)[0]
        if (not name_raw or any(c < 33 or c > 126 for c in name_raw)
                or name_raw.startswith(b"/")):
            raise EvidenceRefused("unsupported section name")
        name = name_raw.decode("ascii")
        if name in result:
            raise EvidenceRefused("duplicate section name")
        size, offset = struct.unpack_from("<II", raw, at + 16)
        if size:
            if offset < table + count * 40 or offset > len(raw) or size > len(raw) - offset:
                raise EvidenceRefused("bad file-backed section bounds")
            spans.append((offset, offset + size))
        result[name] = raw[offset:offset + size] if size else b""
    spans.sort()
    if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
        raise EvidenceRefused("overlapping sections")
    if ".text" not in result or (require_loader_eid and ".eid" not in result):
        raise EvidenceRefused("image missing required .text or loader .eid")
    return result


def compare_loader_sections(exact_raw, control_raw):
    exact, control = read_sections(exact_raw), read_sections(control_raw)
    if set(exact) != set(control):
        raise EvidenceRefused("loader section set changed")
    common, changed = [], []
    for name in sorted(exact):
        left, right = exact[name], control[name]
        entry = {"section": name, "exact_bytes": len(left),
                 "control_bytes": len(right)}
        if left == right:
            common.append(entry)
        else:
            entry["different_byte_positions"] = (
                sum(a != b for a, b in zip(left, right)) + abs(len(left) - len(right)))
            changed.append(entry)
    return dict(identical_sections=common, changed_sections=changed,
                identical_count=len(common), changed_count=len(changed),
                exact_loader_total_bytes=len(exact_raw),
                control_loader_total_bytes=len(control_raw))


def verify_pair(exact_exe, build_info, exact_loader, control_exe, control_loader,
                *, pins=DEFAULT_PINS):
    """Pins override is for synthetic in-process tests only; CLI never exposes it."""
    if (not isinstance(pins, tuple) or len(pins) != 5
            or any(not isinstance(p, str) or len(p) != 64 for p in pins)):
        raise EvidenceRefused("bad pin set")
    # Inspect also establishes Win-x64 and exact .build.info retail version.
    identity = inspect(exact_exe, build_info)
    if identity["binary_sha256"] != pins[0] or identity["build_info_sha256"] != pins[1]:
        raise EvidenceRefused("wrong original 71240 identity")
    paths = (exact_exe, exact_loader, control_exe, control_loader)
    # File content is read into memory only; no byte sequences are output.
    exact_bytes = Path(paths[0]).read_bytes()
    loader_bytes = Path(paths[1]).read_bytes()
    control_bytes = Path(paths[2]).read_bytes()
    control_loader_bytes = Path(paths[3]).read_bytes()
    if any(hashlib.sha256(blob).hexdigest() != wanted for blob, wanted in
           zip((exact_bytes, loader_bytes, control_bytes, control_loader_bytes),
               (pins[0], pins[2], pins[3], pins[4]))):
        raise EvidenceRefused("wrong executable or loader hash")
    if Path(exact_loader).name.casefold() != "wow_loader.dll" or Path(control_loader).name.casefold() != "wow_loader.dll":
        raise EvidenceRefused("unexpected loader filename")
    if Path(control_exe).name.casefold() != "wow.exe":
        raise EvidenceRefused("unexpected control executable")
    read_sections(exact_bytes, require_loader_eid=False)
    read_sections(control_bytes, require_loader_eid=False)
    summary = compare_loader_sections(loader_bytes, control_loader_bytes)
    return {
        "schema": SCHEMA, "build": "12.1.7.71240",
        "original_exe_sha256": pins[0], "original_info_sha256": pins[1],
        "original_loader_sha256": pins[2],
        "control_71319_exe_sha256": pins[3],
        "control_71319_loader_sha256": pins[4],
        "sections": summary,
        "read_only": True, "client_launched": False,
        "bytes_or_secrets_exported": False, "auth_key_verified": False,
        "opcodes_verified": False,
        "status": "GENUINE_PE_PROVENANCE_NOT_AUTH_OR_OPCODE_EVIDENCE",
        "warning": ("Identical code or data is not proof of key absence. Differing .eid "
                    "bytes are not proof of keys, decryption, packet mapping or gameplay.")
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--build-info", required=True, type=Path)
    parser.add_argument("--loader", required=True, type=Path)
    parser.add_argument("--control-exe", required=True, type=Path)
    parser.add_argument("--control-loader", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        report = verify_pair(args.exe, args.build_info, args.loader,
                             args.control_exe, args.control_loader)
    except (InspectionError, EvidenceRefused, OSError, UnicodeError,
            ValueError, TypeError, struct.error):
        print("EVIDENCE_REFUSED: wrong build, loader or malformed PE", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
