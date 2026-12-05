#!/usr/bin/env python3
"""Read-only original-client PE/offset corroboration for *unverified* 71240 opcodes.

This gate checks provenance, file-offset range, and actual raw DWORD equality; NOT packet semantics.
No code injection, game launch, process access, executable dumping or source edits.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from inspect_retail71240 import inspect, InspectionError
from probe_pe_71240 import pe_sections
from compare_71240_opcodes import (compare_candidate, parse_named_opcodes,
                                    EvidenceError)

ORIGINAL_EXE_SHA = "706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132"
ORIGINAL_BUILD_INFO_SHA = "d3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7"
SCHEMA = "tc-retail-71240-static-opcode-offset-corroboration-v1"


def corroborate(candidate, fingerprint, exe, build_info, core,
                *, required_exe_sha=ORIGINAL_EXE_SHA,
                required_build_info_sha=ORIGINAL_BUILD_INFO_SHA):
    """Reject nonoriginal PEs and offsets outside actual file-backed sections.

    Tests can use synthetic fixture-specific pins. CLI deliberately cannot override
    the two original 71240 hashes. Positive output is NEVER an opcode mapping.
    """
    if not isinstance(candidate, dict) or not isinstance(fingerprint, dict) or not isinstance(core, dict):
        raise EvidenceError("expected opcode evidence, fingerprint and core mapping objects")
    if not isinstance(required_exe_sha, str) or not isinstance(required_build_info_sha, str):
        raise EvidenceError("expected hashes must be explicit")
    observed = inspect(exe, build_info)
    if (observed["binary_sha256"] != required_exe_sha
            or observed["build_info_sha256"] != required_build_info_sha):
        raise EvidenceError("not the independently pinned original 71240 evidence")
    for key in ("schema", "build", "platform_arch", "binary_name", "binary_size",
                "binary_sha256", "build_info_sha256", "build_info_exact_retail_version"):
        if observed.get(key) != fingerprint.get(key):
            raise EvidenceError("fingerprint disagrees with independently re-read client")
    report = compare_candidate(candidate, fingerprint, core)

    # Re-hash raw bytes because the file could change after inspect() finished.
    raw = Path(exe).read_bytes()
    if hashlib.sha256(raw).hexdigest() != observed["binary_sha256"]:
        raise EvidenceError("original executable changed during corroboration")
    sections = pe_sections(raw)  # includes overlap and bounds validation
    contexts = []
    for observation in candidate["observations"]:
        offset = observation["file_offset"]
        # Four bytes must be completely within one known file-backed section;
        # simply pointing inside a large executable is insufficient.
        found = [name for name, (start, data) in sections.items()
                 if start <= offset and offset + 4 <= start + len(data)]
        if len(found) != 1:
            raise EvidenceError("candidate points outside a complete inspectable PE section")
        # R175: a fabricated numeric value + a real PE section offset is NOT
        # evidence. Require its exact little-endian DWORD in the original PE.
        # This is still only a byte-level witness, never semantic opcode proof.
        if int.from_bytes(raw[offset:offset + 4], "little") != int(observation["opcode"], 16):
            raise EvidenceError("declared opcode word is absent at its PE file offset")
        contexts.append({"symbol": observation["symbol"], "section": found[0]})
    return {
        "schema": SCHEMA,
        "build": 71240,
        "original_executable_sha256": observed["binary_sha256"],
        "original_build_info_sha256": observed["build_info_sha256"],
        "read_only": True,
        "bytes_or_keys_exported": False,
        "source_modified": False,
        "file_offset_sections_checked": True,
        "file_offset_dword_equality_checked": True,
        "candidate_count": report["candidate_count"],
        "candidate_sections": sorted(contexts, key=lambda x: x["symbol"]),
        "auth_key_verified": False,
        "opcodes_verified": False,
        "status": "UNVERIFIED_STATIC_CANDIDATES_ONLY",
        "warning": ("Even the same four-byte DWORD at a validated PE offset does not prove a packet dispatch "
                    "table, symbolic mapping or authentication key. Independent "
                    "disassembly semantics and authorized protocol corroboration required.")
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--build-info", type=Path, required=True)
    p.add_argument("--fingerprint", type=Path, required=True)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--core", type=Path, required=True,
                   help="Unmodified TrinityCore Opcodes.h, used only for names")
    args = p.parse_args(argv)
    try:
        result = corroborate(
            json.loads(args.candidate.read_text(encoding="utf-8")),
            json.loads(args.fingerprint.read_text(encoding="utf-8")),
            args.exe, args.build_info,
            parse_named_opcodes(args.core.read_text(encoding="utf-8"), "core"))
    except (EvidenceError, InspectionError, OSError, UnicodeError,
            ValueError, KeyError, TypeError, IndexError, OverflowError):
        print("EVIDENCE_REFUSED: nonoriginal client, invalid PE offsets or candidate", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
