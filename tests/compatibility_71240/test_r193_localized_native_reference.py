"""R193 new real-data probe contracts (synthetic reference tokens only)."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/compatibility_71240"))
import verify_public_wdc5_mixed as mixed


class LocalizedReference(unittest.TestCase):
    def test_skill_reference_nonleading_id_and_exact_strings(self):
        item = mixed.pinned_items()["SkillLineAbility"]
        header = []
        values = []
        for field in item["fields"]:
            for index in range(field["size"]):
                header.append(field["name"] + (f"[{index}]" if field["size"] > 1 else ""))
                values.append("42" if field["name"] == "ID" else "test" if field["type"] == "FT_STRING" else "0")
        columns, rows = mixed.validate_rows(item, (",".join(header) + "\n" + ",".join(values) + "\n").encode())
        self.assertEqual(len(columns), 20)
        self.assertEqual(rows[42][:3], ["s74657374", "s74657374", 42])

    def test_production_copy_uses_materialized_offset(self):
        root = Path(__file__).resolve().parents[2]
        source = (root / "src/common/DataStores/DB2FileLoader.cpp").read_text()
        regular = source.split("void DB2FileLoaderRegularImpl::AutoProduceRecordCopies", 1)[1].split("void DB2FileLoaderRegularImpl::FillParentLookup", 1)[0]
        self.assertIn("idFieldOffset = _loadInfo->Meta->GetIndexFieldOffset();", regular)
        self.assertNotIn("GetFieldOffset(_loadInfo->Meta->GetIndexField())", regular)
