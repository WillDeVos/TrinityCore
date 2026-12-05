#!/usr/bin/env python3
"""Verify the independently compiled, synthetic PE against a real Ghidra export."""
import hashlib
import json
from pathlib import Path
import sys

binary, report = map(Path, sys.argv[1:3])
data = json.loads(report.read_text(encoding="utf-8"))
assert data["schema"] == "tc-retail-71240-ghidra-direct-case-v1"
assert data["fixture"] is True
assert data["input_sha256"] == hashlib.sha256(binary.read_bytes()).hexdigest()
assert data["decompile_completed"] >= 1
assert data["numeric_opcode_handler_semantics_verified"] is False
assert data["build_auth_key_verified"] is False
expected = {f"0x{v:06X}" for v in range(0x710100, 0x710108)}
by_label = {label: set() for label in expected}
for row in data["cases"]:
    if row["case_value"] in expected:
        by_label[row["case_value"]].update(row["direct_call_target_rvas"])
assert all(by_label.values()), f"Missing actual direct CALLs: {by_label}; report={data}"
assert len(set.union(*by_label.values())) == 8, f"Expected eight distinct native callees: {by_label}"
assert all(len(value) == 1 for value in by_label.values()), f"Ambiguous synthetic call mapping: {by_label}"
print("R186_REAL_GHIDRA_WIN64_FIXTURE_PASS=8/8_EXACT_CASES_AND_DIRECT_CALLEES")
