"""Mixed integer reference validation; fixtures are synthetic, hosted DB2 is real."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/compatibility_71240"))
import verify_public_wdc5_mixed as m


class MixedWidthPublicWdc5(unittest.TestCase):
    def setUp(self):
        self.items = m.pinned_items()
        self.item = self.items["CharacterLoadout"]

    def test_exact_three_layouts(self):
        self.assertEqual(set(self.items), set(m.TABLES))
        self.assertEqual(self.items["CharacterLoadout"]["fields"][-1]["size"], 2)

    def test_reference_signed_bit_patterns_and_arrays(self):
        columns, rows = m.validate_rows(self.item,
            b"ID,ChrClassID,Purpose,ModID,Field_1_60_1_69876_003,Racemask[0],Racemask[1]\n42,-1,-2,255,1,-1,2\n")
        self.assertEqual(rows[42], [42, 255, 4294967294, 255, 1, 4294967295, 2])
        self.assertEqual(sum(bits // 8 for _, bits, _ in columns), 22)

    def test_rejects_missing_array_element_and_bad_width(self):
        for body in (
            b"ID,ChrClassID,Purpose,ModID,Field_1_60_1_69876_003,Racemask[0]\n42,1,1,1,1,1\n",
            b"ID,ChrClassID,Purpose,ModID,Field_1_60_1_69876_003,Racemask[0],Racemask[1]\n42,128,1,1,1,1,1\n"):
            with self.subTest(body=body), self.assertRaises(m.EvidenceError):
                m.validate_rows(self.item, body)

    def test_unsigned_short_rejects_overflow(self):
        with self.assertRaises(m.EvidenceError):
            m.validate_rows(self.items["UiTextureAtlas"],
                b"ID,FileDataID,UiTextureAtlasSetID,AtlasWidth,AtlasHeight,UiCanvasID\n1,2,3,65536,1,1\n")


if __name__ == "__main__":
    unittest.main()
