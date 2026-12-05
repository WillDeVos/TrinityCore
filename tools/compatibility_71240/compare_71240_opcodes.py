#!/usr/bin/env python3
"""Compare TrinityCore opcodes to *historical* WowPacketParser and optional 71240
static-analysis candidates. Read-only: never accepts guesses as verified opcodes.
No packet contents, credentials, executable bytes or automatic C++ patches.
"""
import argparse
import json
from pathlib import Path
import re
import sys

BASELINE_BUILD = 70340  # WPP V12_1_5_70340 table, reused to 70961
TARGET_BUILD = 71240
PE_SCHEMA = "tc-retail-71240-client-provenance-v1"
EVIDENCE_SCHEMA = "tc-retail-71240-opcode-candidate-v1"
CORE_PATTERN = re.compile(r"^\s*((?:CMSG|SMSG)_[A-Z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+)\s*,", re.M)
WPP_PATTERN = re.compile(r"^\s*\{\s*Opcode\.((?:CMSG|SMSG)_[A-Z0-9_]+)\s*,\s*(0x[0-9A-Fa-f]+)\s*\}", re.M)
HASH_PATTERN = re.compile(r"[a-fA-F0-9]{64}\Z")
NAME_PATTERN = re.compile(r"(?:CMSG|SMSG)_[A-Z0-9_]+\Z")


class EvidenceError(ValueError):
    pass


def parse_named_opcodes(source, kind):
    pat = CORE_PATTERN if kind == "core" else WPP_PATTERN
    out = {}
    for symbol, hexvalue in pat.findall(source):
        value = int(hexvalue, 16)
        if symbol in out and out[symbol] != value:
            raise EvidenceError("conflicting duplicate symbol " + symbol)
        out[symbol] = value
    if not out:
        raise EvidenceError("no named opcodes found in " + kind + " input")
    return out


def baseline_diff(core, wpp):
    same = sorted(name for name, value in wpp.items()
                  if name in core and core[name] == value)
    changed = sorted(name for name, value in wpp.items()
                     if name in core and core[name] != value)
    absent = sorted(set(wpp).difference(core))
    return {
        "baseline_wpp_build": BASELINE_BUILD,
        "baseline_is_not_71240": True,
        "wpp_symbol_count": len(wpp),
        "trinitycore_symbol_count": len(core),
        "matching_historical_symbols": len(same),
        "different_historical_symbols": changed,
        "missing_from_core": absent,
        "handshake_anchor_matches": {
            name: bool(wpp.get(name) == core.get(name) and name in wpp)
            for name in ("CMSG_AUTH_SESSION", "SMSG_AUTH_CHALLENGE",
                         "CMSG_PING", "SMSG_PONG", "CMSG_PLAYER_LOGIN",
                         "SMSG_AUTH_RESPONSE")
        }
    }


def compare_candidate(candidate, fingerprint, core):
    if candidate.get("schema") != EVIDENCE_SCHEMA or candidate.get("build") != TARGET_BUILD:
        raise EvidenceError("71240 opcode evidence schema/build mismatch")
    if fingerprint.get("schema") != PE_SCHEMA or fingerprint.get("build") != "12.1.7.71240":
        raise EvidenceError("invalid original 71240 executable fingerprint")
    sha = candidate.get("exe_sha256")
    if not isinstance(sha, str) or not HASH_PATTERN.fullmatch(sha):
        raise EvidenceError("invalid executable SHA-256")
    if sha.lower() != fingerprint.get("binary_sha256", "").lower():
        raise EvidenceError("opcode candidate was not generated from the fingerprinted executable")
    if fingerprint.get("platform_arch") != "Win-x64" or not fingerprint.get("build_info_exact_retail_version"):
        raise EvidenceError("unsupported platform or unproven retail build")
    if candidate.get("source") != "offline-static-analysis":
        raise EvidenceError("opcode candidate source must be offline static analysis")
    if not isinstance(candidate.get("observations"), list) or not candidate["observations"]:
        raise EvidenceError("no opcode observations")

    seen = set()
    values = {}
    changes = []
    for observation in candidate["observations"]:
        if not isinstance(observation, dict):
            raise EvidenceError("malformed opcode observation")
        name, raw = observation.get("symbol"), observation.get("opcode")
        offset = observation.get("file_offset")
        if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name) or name not in core:
            raise EvidenceError("unknown or invalid named opcode")
        if name in seen:
            raise EvidenceError("duplicate candidate opcode name " + name)
        seen.add(name)
        if not isinstance(raw, str) or not re.fullmatch(r"0x[0-9A-Fa-f]{1,6}", raw):
            raise EvidenceError("invalid candidate numeric opcode")
        value = int(raw, 16)
        if value == 0 or value == 0xBADD:
            raise EvidenceError("invalid or sentinel opcode")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise EvidenceError("file offset must be a nonnegative integer")
        direction = name.split("_", 1)[0]
        if (direction, value) in values:
            raise EvidenceError("duplicate candidate numeric opcode within one direction")
        values[(direction, value)] = name
        changes.append({
            "symbol": name,
            "historical_core_opcode": f"0x{core[name]:06X}",
            "candidate_opcode": f"0x{value:06X}",
            "changed": value != core[name],
            "source_file_offset": offset
        })

    return {
        "candidate_build": TARGET_BUILD,
        "fingerprint_match": True,
        "status": "UNVERIFIED_STATIC_CANDIDATES_ONLY",
        "will_modify_core": False,
        "candidate_count": len(changes),
        "changed_count": sum(e["changed"] for e in changes),
        "differences": sorted(changes, key=lambda x: x["symbol"]),
        "warning": "Matching the PE hash and file offsets does not independently validate opcode semantics. Review disassembly and corroborate before editing Opcodes.h."
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True, help="Local TrinityCore Opcodes.h")
    parser.add_argument("--historical-wpp", type=Path, required=True, help="Official 12.1.5.70340 WPP Opcodes.cs")
    parser.add_argument("--candidate", type=Path, help="Optional local 71240 offline IDA/Ghidra candidate JSON")
    parser.add_argument("--fingerprint", type=Path, help="Matching read-only executable fingerprint JSON")
    args = parser.parse_args(argv)
    try:
        if bool(args.candidate) != bool(args.fingerprint):
            raise EvidenceError("candidate and fingerprint must be supplied together")
        core = parse_named_opcodes(args.core.read_text(encoding="utf-8"), "core")
        wpp = parse_named_opcodes(args.historical_wpp.read_text(encoding="utf-8"), "wpp")
        report = {"schema": "tc-retail-71240-opcode-diff-report-v1",
                  "historical_baseline": baseline_diff(core, wpp)}
        if args.candidate:
            report["candidate"] = compare_candidate(
                json.loads(args.candidate.read_text(encoding="utf-8")),
                json.loads(args.fingerprint.read_text(encoding="utf-8")), core)
        print(json.dumps(report, sort_keys=True, indent=2))
        return 0
    except (EvidenceError, OSError, UnicodeError, json.JSONDecodeError):
        print("EVIDENCE_REFUSED: malformed/unsupported provenance or opcode mapping", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
