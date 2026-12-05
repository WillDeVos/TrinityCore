"""R188 source coverage for WDC5 whole-entry compressed column data."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CompressedColumnLengths(unittest.TestCase):
    def test_all_three_actual_loader_allocations_check_whole_entries_first(self):
        source = (ROOT / "src/common/DataStores/DB2FileLoader.cpp").read_text(encoding="utf-8")
        for variable, entry in (("palletValues[i]", "DB2PalletValue"),
                                ("palletArrayValues[i]", "DB2PalletValue"),
                                ("commonData[i]", "DB2CommonValue")):
            with self.subTest(variable=variable):
                allocation = variable + " = std::make_unique<" + entry + "[]>"
                i = source.index(allocation)
                check = "columnMeta[i].AdditionalDataSize % sizeof(" + entry + ") != 0"
                self.assertIn(check, source[i - 500:i])
                self.assertIn("throw DB2FileLoadException", source[i - 500:i])
                self.assertIn("source->Read(" + variable + ".get(), columnMeta[i].AdditionalDataSize)", source[i:i + 500])

    def test_native_tests_cover_aligned_and_partial_column_entries(self):
        source = (ROOT / "tests/common/DB2FileLoader.cpp").read_text(encoding="utf-8")
        self.assertIn("WDC5 compressed column additional data contains whole entries", source)
        self.assertIn("WDC5 rejects partial compressed column entries before reading", source)
        self.assertIn("invalid.GetAdditionalReadAttempts() == 0", source)
        self.assertIn("valid.GetAdditionalReadAttempts() == 1", source)
        self.assertIn('{2, 8, "common data"}, {3, 4, "pallet"}, {4, 4, "pallet array"}', source)


if __name__ == "__main__":
    unittest.main()
