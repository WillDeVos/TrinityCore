"""Offline regression for public CSV acceptance (not original-client evidence)."""
from pathlib import Path
import importlib.util
import unittest

TOOL = Path(__file__).resolve().parents[2] / "tools/compatibility_71240/verify_public_db2_csv.py"
spec = importlib.util.spec_from_file_location("public_csv", TOOL)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class PublicCsvAcceptance(unittest.TestCase):
    def setUp(self):
        self.items = m.pinned_tables()
        self.item = self.items["GlobalCurve"]

    def test_exact_pinned_tables_and_external_id(self):
        self.assertEqual(len(self.items), 4)
        self.assertEqual([x["name"] for x in m.column_specs(self.item)],
                         ["ID", "CurveID", "Type", "Subtype"])
        self.assertEqual(len(m.column_specs(self.items["TraitSystem"])), 7)

    def test_typed_values_and_aggregate_only(self):
        result = m.validate_csv(self.item, b"ID,CurveID,Type,Subtype\n1,2,-1,0\n2,3,1,7\n")
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["typed_scalar_reads"], 8)
        self.assertEqual(result["nonzero_count_by_column"]["Subtype"], 1)
        self.assertFalse(result["original_binary_layout_verified"])
        self.assertNotIn("rows", result)

    def test_rejects_missing_new_field(self):
        with self.assertRaises(m.EvidenceError):
            m.validate_csv(self.item, b"ID,CurveID,Type\n1,2,3\n")

    def test_rejects_duplicate_ids_and_out_of_range(self):
        for body in (b"1,2,3,4\n1,2,3,4\n", b"-1,2,3,4\n", b"1,2147483648,0,0\n"):
            with self.subTest(body=body), self.assertRaises(m.EvidenceError):
                m.validate_csv(self.item, b"ID,CurveID,Type,Subtype\n" + body)

    def test_rejects_html_empty_and_wrong_width(self):
        for body in (b"<html>not csv</html>", b"ID,CurveID,Type,Subtype\n",
                     b"ID,CurveID,Type,Subtype\n1,2,3\n"):
            with self.subTest(body=body), self.assertRaises(m.EvidenceError):
                m.validate_csv(self.item, body)


if __name__ == "__main__":
    unittest.main()
