"""R192 SkillLineAbility actual runtime projection and probe relationship contract."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class SkillLineAbility71240(unittest.TestCase):
    def test_exact_packed_array_in_structure(self):
        block = read("src/server/game/DataStores/DB2Structure.h").split(
            "struct SkillLineAbilityEntry\n", 1)[1].split("\n};", 1)[0]
        self.assertIn("std::array<int32, 2> Field_5_5_4_67090_014;", block)
        self.assertLess(block.index("Field_5_5_4_67090_014;"), block.index("RaceMask;"))

    def test_actual_twenty_column_projection_and_sql(self):
        load = read("src/server/game/DataStores/DB2LoadInfo.h").split(
            "struct SkillLineAbilityLoadInfo\n", 1)[1].split("\n};", 1)[0]
        names = re.findall(r'\.Name = "([^"]+)"', load)
        self.assertEqual(len(names), 20)
        self.assertEqual(names[-5:], ["SkillupSkillLineID", "Field_5_5_4_67090_0141",
                                      "Field_5_5_4_67090_0142", "RaceMask1", "RaceMask2"])
        self.assertIn("Fields, 20, &SkillLineAbilityMeta", load)
        sql = read("sql/base/dev/hotfixes_database.sql").split(
            "CREATE TABLE `skill_line_ability` (", 1)[1].split("\n) ENGINE", 1)[0]
        self.assertEqual(re.findall(r"^  `([^`]+)` [^\n]+", sql, re.M), names + ["VerifiedBuild"])
        query = read("src/server/database/Database/Implementation/HotfixDatabase.cpp").split(
            "// SkillLineAbility.db2", 1)[1].split("PREPARE_MAX_ID_STMT", 1)[0]
        self.assertIn("SELECT " + ", ".join(names) + " FROM skill_line_ability",
                      "".join(re.findall(r'"([^"]*)"', query)))

    def test_qa_only_migration_and_native_relationship_signedness(self):
        migration = read("docs/compatibility/71240/qa-only-hotfix-migration.sql")
        self.assertIn("ADD COLUMN `Field_5_5_4_67090_0141` int NOT NULL", migration)
        self.assertIn("ADD COLUMN `Field_5_5_4_67090_0142` int NOT NULL", migration)
        probe = read("tools/compatibility_71240/native_public_wdc5.cpp")
        self.assertIn("fields.push_back({meta.IsSignedField(i),", probe)
        self.assertIn('Require(loader.GetRecordCount() <= expected.size(), "unexpected native record count")', probe)


if __name__ == "__main__":
    unittest.main()
