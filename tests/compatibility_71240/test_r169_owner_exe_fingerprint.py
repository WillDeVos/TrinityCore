"""Offline owner client fingerprint cases. Artificial tiny PE files only."""
from pathlib import Path
import importlib.util
import json
import struct
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[2] / "tools" / "compatibility_71240" / "inspect_retail71240.py"
spec = importlib.util.spec_from_file_location("inspect_retail71240", TOOL)
inspector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inspector)


class Retail71240OwnerEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exe = self.root / "Wow.exe"
        self.info = self.root / ".build.info"
        pe = bytearray(256)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 128)
        pe[128:132] = b"PE\x00\x00"
        struct.pack_into("<H", pe, 132, 0x8664)
        struct.pack_into("<H", pe, 152, 0x20B)
        self.exe.write_bytes(pe)
        self.info.write_text(
            "Product!STRING:0|Version!STRING:0|Build Key!HEX:16\n"
            "wow|12.1.7.71240|EXAMPLE-IS-NOT-A-REAL-KEY\n", encoding="utf-8"
        )

    def test_exact_offline_metadata_without_identifying_paths_or_keys(self):
        observed = inspector.inspect(self.exe, self.info)
        self.assertEqual(observed["build"], "12.1.7.71240")
        self.assertEqual(observed["platform_arch"], "Win-x64")
        self.assertEqual(len(observed["binary_sha256"]), 64)
        self.assertEqual(len(observed["build_info_sha256"]), 64)
        self.assertFalse(observed["authentication_key_verified"])
        self.assertFalse(observed["opcode_mapping_verified"])
        self.assertFalse(observed["original_client_executed"])
        serialized = json.dumps(observed)
        self.assertNotIn(str(self.root), serialized)
        self.assertNotIn("EXAMPLE-IS-NOT-A-REAL-KEY", serialized)

    def test_other_build_is_rejected(self):
        self.info.write_text("Product!STRING:0|Version!STRING:0\nwow|12.1.5.70961\n", encoding="utf-8")
        with self.assertRaisesRegex(inspector.InspectionError, "exact required"):
            inspector.inspect(self.exe, self.info)

    def test_non_x64_pe_is_rejected(self):
        raw = bytearray(self.exe.read_bytes())
        struct.pack_into("<H", raw, 132, 0x14C)
        self.exe.write_bytes(raw)
        with self.assertRaisesRegex(inspector.InspectionError, "x64"):
            inspector.inspect(self.exe, self.info)

    def test_ambiguous_build_info_is_rejected(self):
        self.info.write_text(
            "Product!STRING:0|Version!STRING:0\nwow|12.1.7.71240\nwow|12.1.7.71263\n", encoding="utf-8")
        with self.assertRaisesRegex(inspector.InspectionError, "ambiguous"):
            inspector.inspect(self.exe, self.info)


if __name__ == "__main__":
    unittest.main()
