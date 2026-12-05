"""Synthetic opcode evidence validation; does not claim actual 71240 mappings."""
import importlib.util
from pathlib import Path
import unittest

TOOL = Path(__file__).resolve().parents[2] / "tools" / "compatibility_71240" / "compare_71240_opcodes.py"
spec = importlib.util.spec_from_file_location("compare_71240_opcodes", TOOL)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
SYNTHETIC_HASH = "a" * 64
CORE = """
    CMSG_AUTH_SESSION = 0x440001,
    CMSG_PING = 0x440006,
    SMSG_AUTH_CHALLENGE = 0x4C0000,
    SMSG_AUTH_RESPONSE = 0x450001,
"""
WPP = """
{ Opcode.CMSG_AUTH_SESSION, 0x440001 },
{ Opcode.CMSG_PING, 0x440006 },
{ Opcode.SMSG_AUTH_CHALLENGE, 0x4C0000 },
{ Opcode.SMSG_AUTH_RESPONSE, 0x450001 },
"""
FINGERPRINT = {
    "schema": "tc-retail-71240-client-provenance-v1",
    "build": "12.1.7.71240",
    "platform_arch": "Win-x64",
    "build_info_exact_retail_version": True,
    "binary_sha256": SYNTHETIC_HASH
}


class Opcode71240Provenance(unittest.TestCase):
    def setUp(self):
        self.core = compare.parse_named_opcodes(CORE, "core")
        self.wpp = compare.parse_named_opcodes(WPP, "wpp")
        self.evidence = {
            "schema": "tc-retail-71240-opcode-candidate-v1",
            "build": 71240,
            "exe_sha256": SYNTHETIC_HASH,
            "source": "offline-static-analysis",
            "observations": [{
                "symbol": "CMSG_AUTH_SESSION", "opcode": "0x440002", "file_offset": 4321
            }]
        }

    def test_historical_known_mapping_is_a_baseline_not_71240(self):
        report = compare.baseline_diff(self.core, self.wpp)
        self.assertTrue(report["baseline_is_not_71240"])
        self.assertEqual(report["matching_historical_symbols"], 4)
        self.assertEqual(report["different_historical_symbols"], [])

    def test_diff_is_explicitly_unverified_and_does_not_change_source(self):
        result = compare.compare_candidate(self.evidence, FINGERPRINT, self.core)
        self.assertEqual(result["status"], "UNVERIFIED_STATIC_CANDIDATES_ONLY")
        self.assertFalse(result["will_modify_core"])
        self.assertEqual(result["changed_count"], 1)
        self.assertEqual(result["differences"][0]["historical_core_opcode"], "0x440001")

    def test_other_client_hash_is_rejected(self):
        obj = {**self.evidence, "exe_sha256": "b" * 64}
        with self.assertRaises(compare.EvidenceError):
            compare.compare_candidate(obj, FINGERPRINT, self.core)

    def test_wrong_version_rejected(self):
        obj = {**self.evidence, "build": 70961}
        with self.assertRaises(compare.EvidenceError):
            compare.compare_candidate(obj, FINGERPRINT, self.core)

    def test_duplicate_name_rejected(self):
        self.evidence["observations"].append(self.evidence["observations"][0].copy())
        with self.assertRaises(compare.EvidenceError):
            compare.compare_candidate(self.evidence, FINGERPRINT, self.core)

    def test_duplicate_numeric_opcode_same_direction_rejected(self):
        self.evidence["observations"].append({
            "symbol": "CMSG_PING", "opcode": "0x440002", "file_offset": 9999
        })
        with self.assertRaises(compare.EvidenceError):
            compare.compare_candidate(self.evidence, FINGERPRINT, self.core)

    def test_incomplete_or_unrecognized_evidence_is_rejected(self):
        self.evidence["observations"][0]["symbol"] = "CMSG_NOT_A_REAL_OPCODE"
        with self.assertRaises(compare.EvidenceError):
            compare.compare_candidate(self.evidence, FINGERPRINT, self.core)


if __name__ == "__main__":
    unittest.main()
