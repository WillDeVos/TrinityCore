#!/usr/bin/env python3
"""Correlate exact-client IDA opcode candidates with independently exported JAM handlers.

Inputs match agatho/ida-wow-analyzer (2026) JSON artifact layouts:
  wow_opcode_dispatch_switch_<build>.json and wow_jam_messages_<build>.json.
A wire_opcode is computed by that analyzer from a per-build family oracle.
It is NEVER a proven 71240 opcode merely because an RVA/JAM name matches.
No executable patching, game execution, network connection or secret capture.
"""
import argparse
import json
from pathlib import Path
import re
import sys

TARGET = 71240
EXE_SHA = "706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132"
BUILD_INFO_SHA = "d3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7"
REPORT_SCHEMA = "tc-retail-71240-ida-jam-rva-correlation-v1"
JAM_CATEGORIES = {
    "cmsg_messages": "CMSG", "smsg_messages": "SMSG",
    "client_messages": "CMSG", "server_messages": "SMSG",
    "both_messages": None, "unk_messages": None,
    "shared_structures": None, "shared_types": None,
}
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_:<>.]{0,127}\Z")
HEX = re.compile(r"0x[0-9a-fA-F]{1,8}\Z")


class CorrelationError(ValueError):
    pass


def number(value, field, *, allow_none=False):
    if value is None and allow_none:
        return None
    if isinstance(value, bool):
        raise CorrelationError("invalid " + field)
    if isinstance(value, str) and HEX.fullmatch(value):
        value = int(value, 16)
    # TrinityCore's reserved UNKNOWN_OPCODE is never a genuine numeric wire ID.
    if not isinstance(value, int) or value in (0, 0xBADD) or not 0 < value <= 0xFFFFFFFF:
        raise CorrelationError("invalid " + field)
    return value


def document_build(doc, label):
    if not isinstance(doc, dict):
        raise CorrelationError("invalid " + label + " export")
    if doc.get("build") not in (TARGET, str(TARGET)):
        raise CorrelationError("non-exact " + label + " build")


def jam_index(document):
    document_build(document, "JAM")
    rvamap = {}
    total = 0
    for category, implied in JAM_CATEGORIES.items():
        rows = document.get(category) or []
        if not isinstance(rows, list) or len(rows) > 50000:
            raise CorrelationError("invalid JAM category")
        for entry in rows:
            if not isinstance(entry, dict):
                raise CorrelationError("invalid JAM entry")
            if entry.get("handler_rva") in (None, 0, "0x0"):
                continue
            rva = number(entry["handler_rva"], "JAM handler_rva")
            name = entry.get("name")
            direction = entry.get("direction") or implied
            if direction == "BOTH":
                direction = None
            if direction is not None:
                direction = str(direction).upper()
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise CorrelationError("invalid JAM name")
            if direction not in ("CMSG", "SMSG"):
                continue  # ambiguous type; cannot assign direction
            record = (name, direction)
            if rva in rvamap and rvamap[rva] != record:
                raise CorrelationError("conflicting JAM names/directions at same RVA")
            rvamap[rva] = record
            total += 1
    return rvamap, total


def correlate(dispatch, jam, observed_exe_sha):
    """Report links where two separately extracted original-client structures agree.

    Never asserts that a numeric opcode or claimed TC symbolic name is correct:
    the dispatch analyzer may derive wire_opcode through a fallible family map.
    """
    if observed_exe_sha != EXE_SHA:
        raise CorrelationError("wrong original 71240 executable")
    document_build(dispatch, "dispatch")
    if (dispatch.get("type") != "opcode_dispatch_switch"
            or dispatch.get("source") != "ida_switch_router_tree"):
        raise CorrelationError("unrecognized client dispatch source")
    if type(dispatch.get("base0_switches")) is not int or dispatch["base0_switches"] < 1:
        raise CorrelationError("no full-opcode switch reported")
    entries = dispatch.get("handlers")
    if not isinstance(entries, list) or not entries or len(entries) > 50000:
        raise CorrelationError("no valid dispatch handler entries")
    lookup, jam_total = jam_index(jam)
    seen = {}
    result = []
    without_rva_match = 0
    without_wire_value = 0
    direction_disagreement = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise CorrelationError("malformed dispatch entry")
        direction = entry.get("direction")
        if direction not in ("CMSG", "SMSG"):
            raise CorrelationError("dispatch direction unknown")
        rva = number(entry.get("handler_rva"), "dispatch handler_rva")
        # 'opcode' is the plugin's *catalog* index; the synthesized 'wire_opcode'
        # is at most an unverified suggestion. Neither identifies a 71240 handler
        # without original-client case-level and registration-table corroboration.
        catalog = number(entry.get("opcode"), "catalog opcode")
        suggested = number(entry.get("wire_opcode"), "wire opcode", allow_none=True)
        if rva not in lookup:
            without_rva_match += 1
            continue
        jam_name, jam_direction = lookup[rva]
        if direction != jam_direction:
            direction_disagreement += 1
            continue
        if suggested is None:
            without_wire_value += 1
            continue
        key = (direction, suggested)
        if key in seen and seen[key] != (rva, jam_name):
            raise CorrelationError("conflicting numeric wire candidates")
        seen[key] = (rva, jam_name)
        result.append({
            "direction": direction,
            "suggested_wire_opcode": f"0x{suggested:06X}",
            "catalog_opcode_not_wire": f"0x{catalog:06X}",
            "handler_rva": f"0x{rva:X}",
            "client_jam_name": jam_name,
            "client_jam_rva_matched": True,
            "numeric_opcode_verified": False,
            "tc_symbol_verified": False,
        })
    result.sort(key=lambda e: (e["direction"], e["suggested_wire_opcode"], e["handler_rva"]))
    return {
        "schema": REPORT_SCHEMA,
        "build": TARGET,
        "original_exe_sha256": observed_exe_sha,
        "source": "separate-client-dispatch-and-JAM-RVA-join",
        "dispatch_count": len(entries),
        "jam_entries_with_handler": jam_total,
        "correlated_candidate_count": len(result),
        "unmatched_handler_rva": without_rva_match,
        "without_wire_candidate": without_wire_value,
        "direction_disagreement": direction_disagreement,
        "status": "UNVERIFIED_CLIENT_WIRE_CANDIDATES_WITH_JAM_RVA_LINK",
        "build_auth_key_verified": False,
        "numeric_opcode_handler_semantics_verified": False,
        "client_or_server_modified": False,
        "candidates": result,
        "warning": ("Client JAM/RVA correlation improves semantic traceability but does NOT independently "
                    "prove the per-build inferred wire opcode, symbolic name or build auth key. "
                    "Obtain case-level original-client opcode and handler control-flow corroboration "
                    "before any production Opcodes.h or SQL change.")
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path, help="Original, never launched Wow.exe")
    parser.add_argument("--build-info", required=True, type=Path, help="Exact existing Blizzard .build.info")
    parser.add_argument("--dispatch", required=True, type=Path, help="IDA dispatch-switch JSON")
    parser.add_argument("--jam", required=True, type=Path, help="AutoDump JAM JSON")
    args = parser.parse_args(argv)
    try:
        # Use the repository's existing original-client PE+version preflight.
        from inspect_retail71240 import inspect
        fingerprint = inspect(args.exe, args.build_info)
        if (fingerprint["binary_sha256"] != EXE_SHA
                or fingerprint["build_info_sha256"] != BUILD_INFO_SHA):
            raise CorrelationError("original client hashes do not match pinned evidence")
        # Read both exported sources as plain JSON. Never read a memory dump.
        dispatch = json.loads(args.dispatch.read_text(encoding="utf-8"))
        jam = json.loads(args.jam.read_text(encoding="utf-8"))
        output = correlate(dispatch, jam, fingerprint["binary_sha256"])
    except (ValueError, KeyError, TypeError, OSError, UnicodeError, json.JSONDecodeError):
        print("EVIDENCE_REFUSED: untrusted client/IDA build, output or handler semantics", file=sys.stderr)
        return 2
    print(json.dumps(output, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
