"""Entirely synthetic PE32+ proof of R174 fail-closed offset gate."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[2] / "tools" / "compatibility_71240"
sys.path.insert(0, str(TOOLS))
SPEC = importlib.util.spec_from_file_location("r174_gate", TOOLS / "validate_71240_opcode_offsets.py")
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
from inspect_retail71240 import inspect


class OriginalPeOffsetGate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.exe = root / "Wow.exe"
        self.info = root / ".build.info"
        # Minimal synthetic PE32+ with two non-overlapping file-backed sections.
        raw = bytearray(0x500)
        raw[:2] = b"MZ"
        struct.pack_into("<I", raw, 0x3c, 0x80)
        raw[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", raw, 0x84, 0x8664)
        struct.pack_into("<H", raw, 0x86, 2)
        struct.pack_into("<H", raw, 0x94, 0xF0)
        struct.pack_into("<H", raw, 0x98, 0x20B)
        section = 0x188
        for i, (name, off) in enumerate(((b".text", 0x200), (b".rdata", 0x300))):
            at = section + i * 40
            raw[at:at + len(name)] = name
            struct.pack_into("<II", raw, at + 16, 0x100, off)
        # Two actual, synthetic opcode-like DWORDs at their asserted offsets.
        struct.pack_into("<I", raw, 0x210, 0x440002)
        struct.pack_into("<I", raw, 0x304, 0x440002)
        self.exe.write_bytes(raw)
        self.info.write_text("Product!STRING:0|Version!STRING:0\nwow|12.1.7.71240\n", encoding="utf-8")
        self.fp = inspect(self.exe, self.info)
        self.candidate = {
            "schema": "tc-retail-71240-opcode-candidate-v1", "build": 71240,
            "exe_sha256": self.fp["binary_sha256"],
            "source": "offline-static-analysis",
            "observations": [{"symbol": "CMSG_AUTH_SESSION", "opcode": "0x440002", "file_offset": 0x210}]
        }
        self.core = {"CMSG_AUTH_SESSION": 0x440001}

    def report(self, candidate=None, fp=None):
        return GATE.corroborate(candidate if candidate is not None else self.candidate,
                                fp if fp is not None else self.fp,
                                self.exe, self.info, self.core,
                                required_exe_sha=hashlib.sha256(self.exe.read_bytes()).hexdigest(),
                                required_build_info_sha=hashlib.sha256(self.info.read_bytes()).hexdigest())

    def test_synthetic_section_is_only_offset_sanity_not_opcode_proof(self):
        result = self.report()
        self.assertEqual(result["candidate_sections"],
                         [{"symbol": "CMSG_AUTH_SESSION", "section": ".text"}])
        self.assertEqual(result["status"], "UNVERIFIED_STATIC_CANDIDATES_ONLY")
        self.assertFalse(result["opcodes_verified"])
        self.assertFalse(result["auth_key_verified"])
        self.assertNotIn("Wow.exe", json.dumps(result))
        self.assertFalse(result["bytes_or_keys_exported"])

    def test_rdata_offset_is_contained_but_not_proven(self):
        self.candidate["observations"][0]["file_offset"] = 0x304
        self.assertEqual(self.report()["candidate_sections"][0]["section"], ".rdata")

    def test_nonsection_header_and_end_boundary_rejected(self):
        for offset in (0x10, 0x180, 0x2FE, 0x400, 0x100000):
            with self.subTest(offset=offset):
                self.candidate["observations"][0]["file_offset"] = offset
                with self.assertRaises(GATE.EvidenceError):
                    self.report()

    def test_mismatched_fingerprint_rejected(self):
        for key, value in (("binary_size", 1), ("build_info_sha256", "a" * 64),
                           ("platform_arch", "Win-x86")):
            with self.subTest(key=key):
                with self.assertRaises(GATE.EvidenceError):
                    self.report(fp={**self.fp, key: value})

    def test_modified_executable_after_fingerprint_refused(self):
        self.exe.write_bytes(self.exe.read_bytes() + b"X")
        with self.assertRaises(GATE.EvidenceError):
            self.report()

    def test_exact_original_pin_rejects_all_synthetic_executables(self):
        with self.assertRaises(GATE.EvidenceError):
            GATE.corroborate(self.candidate, self.fp, self.exe, self.info, self.core)

    def test_original_offset_alone_cannot_validate_a_fabricated_dword(self):
        for offset in (0x210, 0x304):
            with self.subTest(offset=offset):
                fabricated = {**self.candidate, "observations": [
                    {"symbol": "CMSG_AUTH_SESSION", "opcode": "0x440003",
                     "file_offset": offset}
                ]}
                with self.assertRaisesRegex(GATE.EvidenceError, "absent at"):
                    self.report(candidate=fabricated)

    def test_real_section_with_no_matching_word_is_refused(self):
        fabricated = {**self.candidate, "observations": [
            {"symbol": "CMSG_AUTH_SESSION", "opcode": "0x440002",
             "file_offset": 0x220}
        ]}
        with self.assertRaisesRegex(GATE.EvidenceError, "absent at"):
            self.report(candidate=fabricated)

    def test_bad_candidate_provenance_rejected_before_sections(self):
        with self.assertRaises(GATE.EvidenceError):
            self.report(candidate={**self.candidate, "build": 70961})


if __name__ == "__main__":
    unittest.main()
