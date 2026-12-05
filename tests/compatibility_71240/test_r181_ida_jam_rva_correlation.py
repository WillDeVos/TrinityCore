"""R181: actual IDA dispatch/JAM export shapes; synthetic cases are NOT original client proof."""
import importlib.util
from pathlib import Path
import copy
import unittest

TOOL = Path(__file__).resolve().parents[2] / "tools/compatibility_71240/analyze_71240_dispatch_jam.py"
spec = importlib.util.spec_from_file_location("r181", TOOL)
r181 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r181)


class DispatchJamRvaCorrelation(unittest.TestCase):
    def setUp(self):
        # Format is from agatho/ida-wow-analyzer's actual JSON export writers,
        # not a guessed schema for this project's previous source contracts.
        self.dispatch = {
            "type": "opcode_dispatch_switch", "build": 71240,
            "source": "ida_switch_router_tree", "base0_switches": 3,
            "handlers": [
                {"opcode": "0x440001", "wire_opcode": "0x450001",
                 "tc_name": "CMSG_AUTH_SESSION", "direction": "CMSG", "handler_rva": "0x1200"},
                {"opcode": "0x4C0000", "wire_opcode": "0x4D0000",
                 "tc_name": "SMSG_AUTH_CHALLENGE", "direction": "SMSG", "handler_rva": "0x1300"},
            ],
        }
        self.jam = {"build": 71240,
                    "cmsg_messages": [{"name": "ClientAuthSessionRecord", "handler_rva": "0x1200"}],
                    "smsg_messages": [{"name": "ServerAuthChallengeRecord", "handler_rva": "0x1300"}]}
        self.fingerprint = r181.EXE_SHA

    def test_independent_jam_rva_semantics_join_two_directions(self):
        report = r181.correlate(self.dispatch, self.jam, self.fingerprint)
        self.assertEqual(report["correlated_candidate_count"], 2)
        self.assertEqual(report["unmatched_handler_rva"], 0)
        self.assertEqual(report["candidates"][0]["client_jam_name"], "ClientAuthSessionRecord")
        self.assertEqual(report["candidates"][1]["client_jam_name"], "ServerAuthChallengeRecord")
        self.assertEqual(report["candidates"][0]["suggested_wire_opcode"], "0x450001")
        self.assertEqual(report["candidates"][0]["catalog_opcode_not_wire"], "0x440001")
        self.assertFalse(report["numeric_opcode_handler_semantics_verified"])
        self.assertFalse(report["build_auth_key_verified"])
        self.assertTrue(all(not e["numeric_opcode_verified"] for e in report["candidates"]))

    def test_original_client_sha_is_required(self):
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, "0" * 64)

    def test_wrong_version_dispatch_is_refused(self):
        self.dispatch["build"] = 70961
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_wrong_version_jam_is_refused(self):
        self.jam["build"] = 71319
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_catalog_opcode_is_never_used_as_wire(self):
        self.dispatch["handlers"][0]["wire_opcode"] = None
        report = r181.correlate(self.dispatch, self.jam, self.fingerprint)
        self.assertEqual(report["correlated_candidate_count"], 1)
        self.assertEqual(report["without_wire_candidate"], 1)
        self.assertFalse(any(c["catalog_opcode_not_wire"] == "0x440001" for c in report["candidates"]))

    def test_no_matching_jam_address_means_no_semantic_link(self):
        self.jam["cmsg_messages"][0]["handler_rva"] = "0x9999"
        report = r181.correlate(self.dispatch, self.jam, self.fingerprint)
        self.assertEqual(report["correlated_candidate_count"], 1)
        self.assertEqual(report["unmatched_handler_rva"], 1)

    def test_wrong_direction_does_not_make_mapping(self):
        self.jam["cmsg_messages"][0]["direction"] = "SMSG"
        report = r181.correlate(self.dispatch, self.jam, self.fingerprint)
        self.assertEqual(report["correlated_candidate_count"], 1)
        self.assertEqual(report["direction_disagreement"], 1)

    def test_ambiguous_jam_handler_rva_is_refused(self):
        self.jam["smsg_messages"].append(
            {"name": "DifferentRecord", "handler_rva": "0x1200"})
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_conflicting_numeric_candidate_is_refused(self):
        self.dispatch["handlers"][1]["direction"] = "CMSG"
        self.jam["smsg_messages"][0]["direction"] = "CMSG"
        self.dispatch["handlers"][1]["wire_opcode"] = "0x450001"
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_explicit_wire_zero_and_sentinel_are_refused(self):
        for invalid in ("0x0", "0xBADD", True, "garbage"):
            with self.subTest(invalid=invalid):
                self.dispatch["handlers"][0]["wire_opcode"] = invalid
                with self.assertRaises(r181.CorrelationError):
                    r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_reserved_sentinel_is_rejected_in_catalog_as_well(self):
        self.dispatch["handlers"][0]["opcode"] = "0xBADD"
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_missing_full_opcode_switch_witness_refused(self):
        self.dispatch["base0_switches"] = 0
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_trustless_symbol_name_does_not_determine_jam_semantics(self):
        self.dispatch["handlers"][0]["tc_name"] = "SMSG_FAKE_HISTORICAL_GUESS"
        report = r181.correlate(self.dispatch, self.jam, self.fingerprint)
        self.assertEqual(report["candidates"][0]["client_jam_name"], "ClientAuthSessionRecord")
        self.assertNotIn("SMSG_FAKE_HISTORICAL_GUESS", str(report))

    def test_empty_dispatch_refused_and_input_unchanged(self):
        original = copy.deepcopy(self.dispatch)
        r181.correlate(self.dispatch, self.jam, self.fingerprint)
        self.assertEqual(self.dispatch, original)
        self.dispatch["handlers"] = []
        with self.assertRaises(r181.CorrelationError):
            r181.correlate(self.dispatch, self.jam, self.fingerprint)

    def test_prior_source_contract_remains_present_in_actual_repo(self):
        base = TOOL.parents[2]
        self.assertTrue((base / "tools/compatibility_71240/compare_71240_opcodes.py").exists())
        self.assertTrue((base / "tests/compatibility_71240/test_r179_continued_session_proof.py").exists())
        self.assertTrue((base / "tests/compatibility_71240/test_r180_traffic_key_derivation.py").exists())


if __name__ == "__main__":
    unittest.main()
