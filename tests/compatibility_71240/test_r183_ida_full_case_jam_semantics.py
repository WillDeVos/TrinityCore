"""R183: direct IDA case-label vs independent JAM handler-RVA semantics.

All fixtures are SYNTHETIC, not source evidence for actual 71240 opcodes.
"""
import importlib.util
from pathlib import Path
import sys
import unittest

TOOL = Path(__file__).resolve().parents[2] / "tools/compatibility_71240/export_71240_ida_switch_cases.py"
sys.path.insert(0, str(TOOL.parent))
spec = importlib.util.spec_from_file_location("r183", TOOL)
r183 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r183)

BASE = 0x140000000
TEXT_START = BASE + 0x1000
TEXT_END = BASE + 0x10000
SWITCH = BASE + 0x1100
FUNCTION = BASE + 0x2000
TARGET = BASE + 0x2010


class DirectClientSwitchEvidence(unittest.TestCase):
    def setUp(self):
        self.switches = [{"switch_ea": SWITCH, "default_ea": BASE + 0x3800,
                          "cases": [
                              {"case_value": 0x440002, "target_ea": TARGET,
                               "function_start_ea": FUNCTION,
                               "direct_call_eas": [BASE + 0x2000]},
                              {"case_value": 0x3D002A, "target_ea": BASE + 0x3110,
                               "function_start_ea": BASE + 0x3100,
                               "direct_call_eas": [BASE + 0x3100]}
                          ]}]
        self.jam = {"build": 71240, "cmsg_messages": [
            {"name": "ClientAuthSessionRecord", "handler_rva": "0x2000"}],
            "smsg_messages": [{"name": "ServerOtherRecord", "handler_rva": "0x3100"}]}

    def export(self):
        return r183.extract_cases(r183.EXE_SHA, BASE, TEXT_START, TEXT_END, self.switches)

    def test_extracts_direct_ida_numeric_case_without_historical_family_shift(self):
        out = self.export()
        self.assertEqual(out["full_case_candidates"], 2)
        self.assertEqual(out["cases"][1]["case_value"], "0x440002")
        self.assertEqual(out["cases"][1]["target_rva"], "0x2010")
        self.assertEqual(out["cases"][1]["function_rva"], "0x2000")
        self.assertEqual(out["cases"][1]["direct_call_target_rvas"], ["0x2000"])
        self.assertEqual(out["cases"][1]["switch_rva"], "0x1100")
        self.assertFalse(out["numeric_opcode_handler_semantics_verified"])
        self.assertNotIn("wire_opcode", str(out))

    def test_client_jam_names_supply_direction_not_historical_tc_symbols(self):
        output = r183.correlate_with_jam(self.export(), self.jam)
        self.assertEqual(output["direct_case_client_jam_rva_matches"], 2)
        self.assertEqual({e["direction_from_client_jam"] for e in output["matches"]}, {"CMSG", "SMSG"})
        self.assertEqual({e["client_jam_name"] for e in output["matches"]},
                         {"ClientAuthSessionRecord", "ServerOtherRecord"})
        self.assertFalse(output["numeric_opcode_handler_semantics_verified"])
        self.assertFalse(output["build_auth_key_verified"])

    def test_wrong_sha_not_an_original_client_analysis(self):
        with self.assertRaises(r183.CaseExtractionError):
            r183.extract_cases("0" * 64, BASE, TEXT_START, TEXT_END, self.switches)

    def test_low_index_cases_are_never_upgraded_to_6_digit_opcodes(self):
        self.switches[0]["cases"][0]["case_value"] = 0x29
        out = self.export()
        self.assertEqual(out["skipped_low_index_cases"], 1)
        self.assertEqual(out["full_case_candidates"], 1)

    def test_default_case_not_a_handler(self):
        self.switches[0]["cases"][0]["target_ea"] = self.switches[0]["default_ea"]
        out = self.export()
        self.assertEqual(out["skipped_default_targets"], 1)
        self.assertEqual(out["full_case_candidates"], 1)

    def test_missing_function_in_text_does_not_create_mapping(self):
        self.switches[0]["cases"][0]["function_start_ea"] = BASE + 0x20000
        out = self.export()
        self.assertEqual(out["skipped_nonexecutable_targets"], 1)
        self.assertEqual(out["full_case_candidates"], 1)

    def test_raw_direct_case_is_bound_to_synthetic_jam_handler_address(self):
        self.jam["cmsg_messages"][0]["handler_rva"] = "0x2111"
        out = r183.correlate_with_jam(self.export(), self.jam)
        self.assertEqual(out["direct_case_client_jam_rva_matches"], 1)

    def test_mismatched_target_function_identity_rejected_as_link(self):
        self.jam["cmsg_messages"][0]["handler_rva"] = "0x2010"
        out = r183.correlate_with_jam(self.export(), self.jam)
        self.assertEqual(out["direct_case_client_jam_rva_matches"], 1)

    def test_conflicting_numeric_from_two_client_jam_handlers_rejected(self):
        self.switches[0]["cases"][1]["case_value"] = 0x440002
        with self.assertRaises(r183.CaseExtractionError):
            r183.correlate_with_jam(self.export(), self.jam)

    def test_duplicate_case_in_same_switch_is_rejected(self):
        self.switches[0]["cases"][1]["case_value"] = 0x440002
        with self.assertRaises(r183.CaseExtractionError):
            self.export()

    def test_wrong_case_export_build_not_accepted(self):
        out = self.export()
        out["build"] = 70961
        with self.assertRaises(r183.CaseExtractionError):
            r183.correlate_with_jam(out, self.jam)

    def test_mismatched_jam_build_not_accepted(self):
        self.jam["build"] = 71319
        with self.assertRaises(r183.CaseExtractionError):
            r183.correlate_with_jam(self.export(), self.jam)

    def test_non_numeric_boolean_case_is_rejected(self):
        self.switches[0]["cases"][0]["case_value"] = True
        with self.assertRaises(r183.CaseExtractionError):
            self.export()

    def test_export_is_non_mutating_and_exposes_no_local_path_or_packet(self):
        out = self.export()
        self.assertTrue(out["non_mutating"])
        self.assertNotIn("C:\\", str(out))
        self.assertNotIn("packet_data", str(out))
        self.assertNotIn("secret", str(out).lower())

    def test_original_key_not_claimed_and_no_incorrect_server_mapping(self):
        out = r183.correlate_with_jam(self.export(), self.jam)
        self.assertFalse(out["build_auth_key_verified"])
        self.assertFalse(out["numeric_opcode_handler_semantics_verified"])
        self.assertFalse(out["production_source_modified"])

    def test_containing_dispatcher_is_not_mistaken_for_direct_called_handler(self):
        # Both client JAM names are present but the case contains no actual CALL.
        self.switches[0]["cases"][0]["direct_call_eas"] = []
        output = r183.correlate_with_jam(self.export(), self.jam)
        self.assertEqual(output["direct_case_client_jam_rva_matches"], 1)
        self.assertFalse(any(m["client_jam_name"] == "ClientAuthSessionRecord"
                             for m in output["matches"]))

    def test_direct_callee_can_differ_from_containing_dispatcher(self):
        self.switches[0]["cases"][0]["function_start_ea"] = BASE + 0x1100
        output = r183.correlate_with_jam(self.export(), self.jam)
        self.assertEqual(output["direct_case_client_jam_rva_matches"], 2)
        match = next(m for m in output["matches"] if m["client_jam_name"] == "ClientAuthSessionRecord")
        self.assertEqual(match["case_containing_dispatcher_rva"], "0x1100")
        self.assertEqual(match["function_rva"], "0x2000")
        self.assertTrue(match["direct_call_to_jam_function_observed"])

    def test_no_indirect_or_outside_text_callee_claim(self):
        self.switches[0]["cases"][0]["direct_call_eas"] = [BASE + 0x999999]
        output = r183.correlate_with_jam(self.export(), self.jam)
        self.assertEqual(output["direct_case_client_jam_rva_matches"], 1)

    def test_malformed_direct_callee_evidence_is_refused(self):
        self.switches[0]["cases"][0]["direct_call_eas"] = ["0x2000"]
        with self.assertRaises(r183.CaseExtractionError):
            self.export()

    def test_real_ida_collector_reads_call_xrefs_from_basic_blocks(self):
        body = TOOL.read_text(encoding="utf-8")
        self.assertIn("ida_gdl.FlowChart(", body)
        self.assertIn("idautils.XrefsFrom(", body)
        self.assertIn("ida_xref.fl_CN", body)
        self.assertIn("ida_xref.fl_CF", body)

    def test_original_71240_unavailable_ida_does_not_get_stub_proof(self):
        with self.assertRaises(r183.CaseExtractionError):
            r183.extract_cases(r183.EXE_SHA, BASE, TEXT_START, TEXT_END, [])

    def test_no_instance_or_duplicate_handler_name_proof_if_ambiguous(self):
        self.jam["smsg_messages"].append({"name": "Conflicting", "handler_rva": "0x2000"})
        with self.assertRaises(r183.CaseExtractionError):
            r183.correlate_with_jam(self.export(), self.jam)

    def test_no_source_patching_in_exporter(self):
        text = TOOL.read_text(encoding="utf-8")
        self.assertIn("ida_xref.calc_switch_cases", text)
        self.assertIn("retrieve_input_file_sha256", text)
        self.assertNotIn("patch_bytes(", text)
        self.assertNotIn("ida_bytes.patch", text)
        self.assertNotIn("OpenProcess", text)
        self.assertNotIn("SendPacket(", text)


if __name__ == "__main__":
    unittest.main()
