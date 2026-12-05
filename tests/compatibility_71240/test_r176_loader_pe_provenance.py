"""Synthetic-only tests for exact dual-PE provenance; no retail bytes in CI."""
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
spec = importlib.util.spec_from_file_location("r176_loader", TOOLS / "compare_original_71240_loader.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def synthetic_pe(eid=b"AAAA", text=b"CODE", rdata=b"DATA"):
    # PE32+ with 3 properly bounded synthetic file sections.
    raw = bytearray(0x700)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 60, 0x80)
    raw[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", raw, 0x84, 0x8664, 3)
    struct.pack_into("<H", raw, 0x94, 0xF0)
    struct.pack_into("<H", raw, 0x98, 0x20B)
    for i, (name, offset, data) in enumerate((
        (b".text", 0x200, text), (b".rdata", 0x300, rdata), (b".eid", 0x400, eid))):
        at = 0x188 + i * 40
        raw[at:at + len(name)] = name
        struct.pack_into("<II", raw, at + 16, len(data), offset)
        raw[offset:offset + len(data)] = data
    return bytes(raw)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class LoaderOriginalControl(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.exe = root / "exact" / "Wow.exe"
        self.info = root / "exact" / ".build.info"
        self.loader = root / "exact" / "Wow_loader.dll"
        self.control_exe = root / "control" / "Wow.exe"
        self.control_loader = root / "control" / "Wow_loader.dll"
        self.exe.parent.mkdir()
        self.control_exe.parent.mkdir()
        self.exe.write_bytes(synthetic_pe(eid=b"71240"))
        self.info.write_text("Product!STRING:0|Version!STRING:0\nwow|12.1.7.71240\n")
        self.loader.write_bytes(synthetic_pe(eid=b"AAAA"))
        self.control_exe.write_bytes(synthetic_pe(eid=b"71319"))
        self.control_loader.write_bytes(synthetic_pe(eid=b"BBBB"))
        self.pins = tuple(digest(f) for f in (
            self.exe, self.info, self.loader, self.control_exe, self.control_loader))

    def verify(self, **kw):
        return tool.verify_pair(self.exe, self.info, self.loader,
                                self.control_exe, self.control_loader,
                                pins=kw.get("pins", self.pins))

    def test_only_eid_diff_is_section_level_not_auth_evidence(self):
        report = self.verify()
        stats = report["sections"]
        self.assertEqual(stats["changed_count"], 1)
        self.assertEqual(stats["changed_sections"][0]["section"], ".eid")
        self.assertEqual(stats["identical_count"], 2)
        self.assertFalse(report["auth_key_verified"])
        self.assertFalse(report["opcodes_verified"])
        self.assertTrue(report["read_only"])
        self.assertNotIn(str(self.exe.parent), json.dumps(report))

    def test_wrong_loader_pin_refused(self):
        p = list(self.pins)
        p[2] = "f" * 64
        with self.assertRaises(tool.EvidenceRefused):
            self.verify(pins=tuple(p))

    def test_changed_loader_bytes_refused_even_when_size_matches(self):
        self.loader.write_bytes(synthetic_pe(eid=b"CCCC"))
        with self.assertRaises(tool.EvidenceRefused):
            self.verify()

    def test_wrong_executable_pin_refused(self):
        p = list(self.pins)
        p[0] = "f" * 64
        with self.assertRaises(tool.EvidenceRefused):
            self.verify(pins=tuple(p))

    def test_default_original_pins_reject_synthetic_client(self):
        with self.assertRaises(tool.EvidenceRefused):
            tool.verify_pair(self.exe, self.info, self.loader,
                             self.control_exe, self.control_loader)

    def test_wrong_or_ambiguous_build_refused(self):
        self.info.write_text("Product!STRING:0|Version!STRING:0\nwow|12.1.7.71319\n")
        with self.assertRaises(ValueError):
            self.verify()

    def test_malformed_pe_header_refused(self):
        with self.assertRaises(tool.EvidenceRefused):
            tool.read_sections(b"BAD")
        with self.assertRaises(tool.EvidenceRefused):
            tool.read_sections(b"MZ" + bytes(200))

    def test_duplicate_section_name_refused(self):
        raw = bytearray(synthetic_pe())
        raw[0x188 + 40:0x188 + 40 + 8] = b".text\x00\x00\x00"
        with self.assertRaises(tool.EvidenceRefused):
            tool.read_sections(bytes(raw))

    def test_overlapping_sections_refused(self):
        raw = bytearray(synthetic_pe())
        struct.pack_into("<II", raw, 0x188 + 40 + 16, 0x120, 0x200)
        with self.assertRaises(tool.EvidenceRefused):
            tool.read_sections(bytes(raw))

    def test_section_overrun_refused(self):
        raw = bytearray(synthetic_pe())
        struct.pack_into("<II", raw, 0x188 + 16, 0x10000, 0x200)
        with self.assertRaises(tool.EvidenceRefused):
            tool.read_sections(bytes(raw))

    def test_changed_byte_positions_exact(self):
        s = tool.compare_loader_sections(
            synthetic_pe(eid=b"AAAA"), synthetic_pe(eid=b"BBBBB"))
        self.assertEqual(s["changed_sections"][0]["different_byte_positions"], 5)

    def test_standard_executable_without_loader_eid_is_supported(self):
        raw = bytearray(synthetic_pe())
        raw[0x188 + 80:0x188 + 88] = b".misc\x00\x00\x00"
        self.assertIn(".text", tool.read_sections(bytes(raw), require_loader_eid=False))
        with self.assertRaises(tool.EvidenceRefused):
            tool.read_sections(bytes(raw))

    def test_absence_of_eid_refused(self):
        raw = bytearray(synthetic_pe())
        raw[0x188 + 80:0x188 + 88] = b".xyz\x00\x00\x00\x00"
        with self.assertRaises(tool.EvidenceRefused):
            tool.read_sections(bytes(raw))


if __name__ == "__main__":
    unittest.main()
