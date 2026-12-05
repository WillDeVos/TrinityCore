#!/usr/bin/env python3
"""Read-only, original-client IDA full-switch-case exporter + JAM RVA join.

Unlike family-shift-derived `wire_opcode`, numeric case labels come straight
from IDA's calc_switch_cases(ea, si) for the loaded exact-Win64 71240 binary.
A match is a CLIENT-SIDE CANDIDATE until packet-dispatch control flow is proved.
No game launch, injection, network, key extraction, IDB writes, or C++ edits.
"""
import argparse
import json
from pathlib import Path
import sys

from analyze_71240_dispatch_jam import EXE_SHA, jam_index, CorrelationError

SCHEMA = "tc-retail-71240-ida-direct-switch-case-v1"
REPORT_SCHEMA = "tc-retail-71240-direct-case-jam-rva-v1"
BUILD = 71240
MIN_FULL_CASE = 0x10000
MAX_OPCODE = 0xFFFFFF
MAX_SWITCHES = 100000
MAX_CASES_PER_SWITCH = 100000


class CaseExtractionError(ValueError):
    pass


def _integer(value, what):
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise CaseExtractionError("invalid " + what)
    return value


def extract_cases(input_sha256, image_base, text_start, text_end, switches):
    """Pure counterpart of the IDA extractor; never trusts opcode names.

    Each switch has `switch_ea`, optional `default_ea`, and `cases` with
    integer `case_value`, `target_ea`, `function_start_ea` and verified
    `direct_call_eas` (IDAPython code xrefs in that case's basic block).
    The containing function is usually a DISPATCHER, not the handler.  Only
    observed direct-call callee RVAs may be correlated to client JAM handlers.
    A full-size *case label* is not proof the switch uses a packet opcode!
    """
    if input_sha256 != EXE_SHA:
        raise CaseExtractionError("IDA input is not original exact 71240 Win-x64")
    image_base = _integer(image_base, "image base")
    text_start = _integer(text_start, ".text start")
    text_end = _integer(text_end, ".text end")
    if image_base == 0 or not image_base <= text_start < text_end:
        raise CaseExtractionError("invalid executable address ranges")
    if not isinstance(switches, list) or not switches or len(switches) > MAX_SWITCHES:
        raise CaseExtractionError("no valid original-client switches")
    evidence = []
    skipped_indices = 0
    skipped_defaults = 0
    skipped_outside_text = 0
    seen = set()
    for switch in switches:
        if not isinstance(switch, dict):
            raise CaseExtractionError("invalid switch record")
        ea = _integer(switch.get("switch_ea"), "switch address")
        if not text_start <= ea < text_end:
            raise CaseExtractionError("switch outside executable .text")
        default = switch.get("default_ea")
        if default is not None:
            default = _integer(default, "default target")
        cases = switch.get("cases")
        if not isinstance(cases, list) or not cases or len(cases) > MAX_CASES_PER_SWITCH:
            raise CaseExtractionError("invalid switch case records")
        for case in cases:
            if not isinstance(case, dict):
                raise CaseExtractionError("invalid case record")
            val = _integer(case.get("case_value"), "raw switch case label")
            target = _integer(case.get("target_ea"), "case target")
            start = _integer(case.get("function_start_ea"), "case function start")
            if val < MIN_FULL_CASE or val > MAX_OPCODE or val == 0xBADD:
                skipped_indices += 1
                continue
            if default is not None and target == default:
                skipped_defaults += 1
                continue
            if not text_start <= target < text_end or not text_start <= start <= target:
                skipped_outside_text += 1
                continue
            # A switch target commonly falls INSIDE its containing dispatcher,
            # never in a packet reader. Only direct CALL xrefs from this case's
            # basic block may identify a handler. Do not equate the enclosing
            # function's RVA with a JAM reader RVA.
            direct_calls = case.get("direct_call_eas", [])
            if not isinstance(direct_calls, list) or len(direct_calls) > 1024:
                raise CaseExtractionError("invalid direct-call evidence")
            call_rvas = set()
            for called_ea in direct_calls:
                called_ea = _integer(called_ea, "direct call destination")
                if text_start <= called_ea < text_end:
                    call_rvas.add(called_ea - image_base)
            key = (ea, val)
            if key in seen:
                raise CaseExtractionError("duplicate numeric case at same switch")
            seen.add(key)
            evidence.append({
                "case_value": f"0x{val:06X}",
                "switch_rva": f"0x{ea - image_base:X}",
                "target_rva": f"0x{target - image_base:X}",
                "function_rva": f"0x{start - image_base:X}",
                "direct_call_target_rvas": [f"0x{x:X}" for x in sorted(call_rvas)],
                "case_source": "IDA_calc_switch_cases_exact_numeric",
                "is_packet_dispatch_verified": False
            })
    evidence.sort(key=lambda e: (e["switch_rva"], e["case_value"], e["target_rva"]))
    return {
        "schema": SCHEMA, "build": BUILD, "original_ida_input_sha256": input_sha256,
        "source": "ida_xref.calc_switch_cases",
        "full_case_candidates": len(evidence), "skipped_low_index_cases": skipped_indices,
        "skipped_default_targets": skipped_defaults,
        "skipped_nonexecutable_targets": skipped_outside_text,
        "numeric_opcode_handler_semantics_verified": False, "build_auth_key_verified": False,
        "non_mutating": True, "cases": evidence,
        "warning": "Exact case labels and code targets can also come from unrelated switches. Only genuine client packet dispatch and type-name control flow can establish 71240 numeric opcode semantics."
    }


def correlate_with_jam(case_export, jam):
    """Tie direct numeric switch cases to independent client JAM handler RVAs.

    Deliberately never inherits third-party TC names or family-shift offsets,
    and never mistakes the CONTAINING DISPATCHER for a JAM handler.
    Only IDA-observed direct call targets from the case block are eligible.
    """
    if not isinstance(case_export, dict) or case_export.get("schema") != SCHEMA or case_export.get("build") != BUILD or case_export.get("original_ida_input_sha256") != EXE_SHA:
        raise CaseExtractionError("not an exact-build direct-switch export")
    rows = case_export.get("cases")
    if not isinstance(rows, list) or not rows:
        raise CaseExtractionError("no direct IDA switch case evidence")
    try:
        jam_by_rva, total = jam_index(jam)
    except CorrelationError as exc:
        raise CaseExtractionError("JAM evidence invalid") from exc
    matches = []
    seen = {}
    for entry in rows:
        if not isinstance(entry, dict) or entry.get("case_source") != "IDA_calc_switch_cases_exact_numeric":
            raise CaseExtractionError("unrecognized switch case source")
        label = entry.get("case_value")
        calls = entry.get("direct_call_target_rvas")
        if not isinstance(label, str) or not isinstance(calls, list) or len(calls) > 1024:
            raise CaseExtractionError("missing numeric case or direct call evidence")
        try:
            numeric = int(label, 16)
        except ValueError as exc:
            raise CaseExtractionError("invalid numeric switch case") from exc
        if not MIN_FULL_CASE <= numeric <= MAX_OPCODE or numeric == 0xBADD:
            raise CaseExtractionError("invalid numeric switch case")
        for rva in calls:
            if not isinstance(rva, str) or not rva.startswith("0x"):
                raise CaseExtractionError("invalid direct callee RVA")
            try:
                callee_rva = int(rva, 16)
            except ValueError as exc:
                raise CaseExtractionError("invalid direct callee RVA") from exc
            if callee_rva <= 0 or callee_rva > 0xFFFFFFFF:
                raise CaseExtractionError("invalid direct callee RVA")
            if callee_rva not in jam_by_rva:
                continue
            name, direction = jam_by_rva[callee_rva]
            key = (direction, numeric)
            if key in seen and seen[key] != (callee_rva, name):
                raise CaseExtractionError("ambiguous numeric cases across matched JAM functions")
            if key in seen:
                continue  # same direct handler reached by more than one case block
            seen[key] = (callee_rva, name)
            matches.append({
                "numeric_direct_case_candidate": f"0x{numeric:06X}",
                "direction_from_client_jam": direction,
                "client_jam_name": name,
                "function_rva": f"0x{callee_rva:X}",
                "case_containing_dispatcher_rva": entry.get("function_rva"),
                "switch_rva": entry.get("switch_rva"),
                "target_rva": entry.get("target_rva"),
                "direct_call_to_jam_function_observed": True,
                "numeric_opcode_verified": False,
                "tc_handler_symbol_verified": False
            })
    matches.sort(key=lambda x: (x["direction_from_client_jam"], x["numeric_direct_case_candidate"], x["function_rva"]))
    return {
        "schema": REPORT_SCHEMA, "build": BUILD, "original_ida_input_sha256": EXE_SHA,
        "case_count": len(rows), "client_jam_handler_count": total,
        "direct_case_client_jam_rva_matches": len(matches),
        "status": "DIRECT_NUMERIC_CLIENT_CASE_CALLSITE_JAM_RVA_CANDIDATES_ONLY",
        "build_auth_key_verified": False, "numeric_opcode_handler_semantics_verified": False,
        "production_source_modified": False, "matches": matches,
        "warning": ("An IDA-observed direct CALL from a switch branch to a client JAM function " 
                    "is stronger than merely matching its enclosing dispatcher; this alone does not "
                    "demonstrate the switch receives/decrypts packet opcode values. "
                    "Trace opcode input/control-flow before applying values to Opcodes.h.")
    }


def collect_in_ida(switch_addresses=None):
    """Run only inside an already-open IDA database. Never changes the IDB.

    Specify switch_addresses to restrict to user-reviewed candidate dispatchers,
    otherwise examine IDA's existing executable .text instruction heads.
    If IDA cannot decode protected .text, refuse rather than claim opcodes.
    """
    try:
        import ida_nalt
        import ida_segment
        import ida_xref
        import ida_funcs
        import ida_gdl
        import idautils
    except ImportError as exc:
        raise CaseExtractionError("IDA Python 9.x required for live IDB inspection") from exc
    digest = ida_nalt.retrieve_input_file_sha256()
    if not isinstance(digest, bytes) or digest.hex() != EXE_SHA:
        raise CaseExtractionError("loaded IDA input SHA does not match pinned original Wow.exe")
    base = int(ida_nalt.get_imagebase())
    seg = ida_segment.get_segm_by_name(".text")
    if seg is None:
        raise CaseExtractionError("original IDA image has no .text segment")
    start, end = int(seg.start_ea), int(seg.end_ea)
    addresses = (list(switch_addresses) if switch_addresses is not None
                 else idautils.Heads(start, end))
    def direct_calls_in_case_block(target):
        """Read only direct CALL xrefs inside the case's own basic block.

        Containing-function RVAs are not callee RVAs. Follow no indirect calls,
        guessed thunks or guessed successor paths: if no exact direct call can
        be observed, leave this case uncorrelated.
        """
        enclosing = ida_funcs.get_func(target)
        if enclosing is None:
            return []
        for block in ida_gdl.FlowChart(enclosing):
            if not block.start_ea <= target < block.end_ea:
                continue
            destinations = set()
            for insn_ea in idautils.Heads(target, block.end_ea):
                for xref in idautils.XrefsFrom(insn_ea, 0):
                    if xref.type not in (ida_xref.fl_CN, ida_xref.fl_CF):
                        continue
                    callee = ida_funcs.get_func(xref.to)
                    if (callee is not None and callee.start_ea == xref.to
                            and start <= xref.to < end):
                        destinations.add(int(xref.to))
            return sorted(destinations)
        return []

    switches = []
    for ea in addresses:
        ea = int(ea)
        if not start <= ea < end:
            continue
        try:
            si = ida_nalt.get_switch_info(ea)
        except TypeError:
            si = ida_nalt.switch_info_t()
            if ida_nalt.get_switch_info(si, ea) <= 0:
                continue
        if si is None or isinstance(si, (int, bool)):
            continue
        decoded = ida_xref.calc_switch_cases(ea, si)
        if decoded is None:
            continue
        case_groups, targets = decoded.cases, decoded.targets
        if len(case_groups) != len(targets):
            raise CaseExtractionError("IDA case/target vector length mismatch")
        rec = {"switch_ea": ea, "default_ea": None, "cases": []}
        default = int(getattr(si, "defjump", 0))
        if start <= default < end:
            rec["default_ea"] = default
        for group, target in zip(case_groups, targets):
            target = int(target)
            func = ida_funcs.get_func(target)
            if func is None:
                continue
            for value in group:
                rec["cases"].append({
                    "case_value": int(value), "target_ea": target,
                    "function_start_ea": int(func.start_ea),
                    "direct_call_eas": direct_calls_in_case_block(target)
                })
        if rec["cases"]:
            switches.append(rec)
        if len(switches) > MAX_SWITCHES:
            raise CaseExtractionError("too many IDA switches")
    return extract_cases(digest.hex(), base, start, end, switches)


def write_from_ida(output_path, switch_addresses=None):
    """Optional IDA-console entrypoint, explicit output outside client vault."""
    result = collect_in_ida(switch_addresses)
    output = Path(output_path)
    if output.exists():
        raise CaseExtractionError("refusing overwrite of existing evidence")
    output.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    return {"case_count": result["full_case_candidates"], "output": str(output)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", required=True, type=Path, help="Prior IDA direct-switch JSON export")
    parser.add_argument("--jam", required=True, type=Path, help="Same exact-build independent client JAM metadata export")
    args = parser.parse_args(argv)
    try:
        cases = json.loads(args.cases.read_text(encoding="utf-8"))
        jam = json.loads(args.jam.read_text(encoding="utf-8"))
        report = correlate_with_jam(cases, jam)
    except (CaseExtractionError, OSError, UnicodeError, ValueError, TypeError, json.JSONDecodeError):
        print("EVIDENCE_REFUSED: unavailable or unproven original 71240 switch/JAM semantic link", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
