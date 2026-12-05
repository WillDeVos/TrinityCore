"""PE scan with entirely synthetic files; original client's binary never enters CI."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

TOOL_ROOT = Path(__file__).resolve().parents[2] / "tools" / "compatibility_71240"
sys.path.insert(0, str(TOOL_ROOT))
spec = importlib.util.spec_from_file_location("probe_pe_71240", TOOL_ROOT / "probe_pe_71240.py")
probe_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe_mod)


class NativePeEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.exe = base / "Wow.exe"
        self.info = base / ".build.info"
        raw = bytearray(2048)
        raw[:2] = b"MZ"
        struct.pack_into("<I", raw, 60, 128)
        raw[128:132] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", raw, 132, 0x8664, 3, 0, 0, 0, 240, 0)
        struct.pack_into("<H", raw, 152, 0x20B)
        for i, name in enumerate((b".text", b".rdata", b".data")):
            struct.pack_into("<8sIIIIIIHHI", raw, 392 + i * 40,
                             name, 512, (i + 1) * 4096,
                             512, (i + 1) * 512, 0, 0, 0, 0, 0)
        raw[600:604] = (0x440001).to_bytes(4, "little")
        raw[1100:1104] = (0x4C0000).to_bytes(4, "little")
        self.exe.write_bytes(raw)
        self.info.write_text("Product!STRING:0|Version!STRING:0|Build Key!HEX:16\n"
                             "wow|12.1.7.71240|SYNTHETIC-DONT-LEAK\n", encoding="utf-8")
        self.sha = hashlib.sha256(raw).hexdigest()

    def test_strict_build_fingerprint_and_non_sensitive_pattern_counts(self):
        result = probe_mod.probe(self.exe, self.info, self.sha)
        self.assertEqual(result["binary_sha256"], self.sha)
        self.assertEqual(result["architecture"], "Win-x64")
        self.assertEqual(result["historical_70340_WPP_raw_opcode_pattern_counts"]["CMSG_AUTH_SESSION"][".text"], 1)
        self.assertEqual(result["historical_70340_WPP_raw_opcode_pattern_counts"]["SMSG_AUTH_CHALLENGE"][".rdata"], 1)
        self.assertFalse(result["auth_key_verified"])
        self.assertFalse(result["opcodes_verified"])
        out = json.dumps(result)
        self.assertNotIn(str(self.exe.parent), out)
        self.assertNotIn("SYNTHETIC-DONT-LEAK", out)

    def test_wrong_expected_sha_refused(self):
        with self.assertRaises(probe_mod.InspectionError):
            probe_mod.probe(self.exe, self.info, "f" * 64)

    def test_other_client_build_refused(self):
        self.info.write_text("Product!STRING:0|Version!STRING:0\nwow|12.1.7.71319\n", encoding="utf-8")
        with self.assertRaises(probe_mod.InspectionError):
            probe_mod.probe(self.exe, self.info, self.sha)

    def test_overlapping_sections_refused(self):
        raw = bytearray(self.exe.read_bytes())
        struct.pack_into("<I", raw, 392 + 40 + 20, 512)
        with self.assertRaisesRegex(probe_mod.InspectionError, "overlapping"):
            probe_mod.pe_sections(raw)

    def test_out_of_file_sections_refused(self):
        raw = bytearray(self.exe.read_bytes())
        struct.pack_into("<I", raw, 392 + 20, len(raw) + 10)
        with self.assertRaisesRegex(probe_mod.InspectionError, "outside file"):
            probe_mod.pe_sections(raw)


if __name__ == "__main__":
    unittest.main()
