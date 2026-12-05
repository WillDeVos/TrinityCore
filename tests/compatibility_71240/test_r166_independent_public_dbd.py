"""Independent exact-client 12.1.7.71240 DB2 metadata verification.
Pinned public WoWDBDefs DBD data is recorded in three source-derived fixtures.
This validates the first-party metadata's type, width, array extents, signedness,
ID/parent-index fields, field counts and layout hash. It does NOT validate
CASC/WDC5 record decompression, packet opcodes or world login.
"""
from pathlib import Path
import json
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = Path(__file__).parent / "fixtures"
PINNED_WOWDBDEFS = "7f300e661e8e9d7317a5558e9b1e0007359dcff9"
CLIENT = "12.1.7.71240"
META_FIELD_RE = re.compile(
    r"\{\s*\.Type\s*=\s*(FT_[A-Z_]+)\s*,\s*"
    r"\.ArraySize\s*=\s*(\d+)\s*,\s*"
    r"\.IsSigned\s*=\s*(true|false)\s*\}"
)

class PublicWoWDBDefs71240Metadata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.meta = (ROOT / "src/server/game/DataStores/DB2Metadata.h").read_text(
            encoding="utf-8"
        )
        cls.manifests = [
            json.loads((FIXTURE_DIR / f"r166_pinned_dbd_part{i}.json").read_text(encoding="utf-8"))
            for i in (1, 2, 3)
        ]

    def test_exact_26_pinned_public_layouts(self):
        names = []
        checked_fields = 0
        for manifest in self.manifests:
            self.assertEqual(manifest["schema"], "r166-pinned-independent-wowdbdefs-71240-v1")
            self.assertEqual(manifest["verifiedSource"], "wowdev/WoWDBDefs")
            for item in manifest["items"]:
                with self.subTest(table=item["table"]):
                    names.append(item["table"])
                    self.assertEqual(item["publicDbdCommit"], PINNED_WOWDBDEFS)
                    self.assertEqual(item["clientVersion"], CLIENT)
                    self.assertRegex(item["publicDbdBlob"], r"^[a-f0-9]{40}$")
                    self.assertEqual(len(item["fields"]), item["fieldCount"])
                    checked_fields += item["fieldCount"]
                    blocks = re.findall(
                        r"struct " + re.escape(item["table"]) +
                        r"Meta\n\{[\s\S]*?^\};", self.meta, re.M
                    )
                    self.assertEqual(len(blocks), 1)
                    block = blocks[0]
                    self.assertIn(item["layoutHash"], block)
                    self.assertIn(
                        f"Fields[{item['fieldCount']}]", block
                    )
                    for key, value in (
                        ("FileDataId", item["fileDataId"]),
                        ("IndexField", item["index"]),
                        ("ParentIndexField", item["parent"]),
                        ("FieldCount", item["fieldCount"]),
                        ("FileFieldCount", item["fileFieldCount"]),
                    ):
                        self.assertRegex(block, rf"\.{key}\s*=\s*{value}\s*,")
                    actual = [
                        {"type": typ, "size": int(size), "signed": flag == "true"}
                        for typ, size, flag in META_FIELD_RE.findall(block)
                    ]
                    expected = [
                        {"type": field["type"], "size": field["size"],
                         "signed": field["signed"]}
                        for field in item["fields"]
                    ]
                    self.assertEqual(actual, expected)
        self.assertEqual(len(names), 26)
        self.assertEqual(len(set(names)), 26)
        self.assertGreater(checked_fields, 350)

if __name__ == "__main__":
    unittest.main()
