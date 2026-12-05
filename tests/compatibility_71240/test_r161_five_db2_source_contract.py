"""Static fail-closed checks for a source-only exact retail 71240 DB2 port.
This does not assert WDC5 decoding, auth, opcodes, or playability.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPECS = [
  {
    "name": "GlobalCurve",
    "table": "global_curve",
    "newHash": "1DC57BDD",
    "field": "Subtype",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "CurveID",
      "Type",
      "Subtype"
    ],
    "metaCount": 3
  },
  {
    "name": "NameGen",
    "table": "name_gen",
    "newHash": "584300FA",
    "field": "NameType",
    "cpp": "uint8",
    "sqltype": "tinyint unsigned",
    "cols": [
      "ID",
      "Name",
      "RaceID",
      "Sex",
      "NameType"
    ],
    "metaCount": 4
  },
  {
    "name": "SpellDuration",
    "table": "spell_duration",
    "newHash": "4FDF0951",
    "field": "DurationPerLevel",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "Duration",
      "DurationPerLevel",
      "MaxDuration",
      "DurationPerResource"
    ],
    "metaCount": 4
  },
  {
    "name": "TraitCurrencySource",
    "table": "trait_currency_source",
    "newHash": "4C49B6AA",
    "field": "SuperDistrictSetID",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "Requirement",
      "ID",
      "TraitCurrencyID",
      "Amount",
      "QuestID",
      "AchievementID",
      "PlayerLevel",
      "TraitNodeEntryID",
      "SuperDistrictSetID",
      "OrderIndex"
    ],
    "metaCount": 10
  },
  {
    "name": "TraitSystem",
    "table": "trait_system",
    "newHash": "C42D9A70",
    "field": "SpecializationID",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "Flags",
      "WidgetSetID",
      "TraitChangeSpell",
      "ItemID",
      "VariationType",
      "SpecializationID"
    ],
    "metaCount": 7
  }
]

class Retail71240DB2SourceContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.meta = (ROOT / "src/server/game/DataStores/DB2Metadata.h").read_text()
        cls.load = (ROOT / "src/server/game/DataStores/DB2LoadInfo.h").read_text()
        cls.structure = (ROOT / "src/server/game/DataStores/DB2Structure.h").read_text()
        cls.queries = (ROOT / "src/server/database/Database/Implementation/HotfixDatabase.cpp").read_text()
        cls.schema = (ROOT / "sql/base/dev/hotfixes_database.sql").read_text()

    def test_exact_five_source_surfaces(self):
        for s in SPECS:
            with self.subTest(s=s["name"]):
                n = s["name"]
                def block(source, pattern):
                    matches = re.findall(pattern, source, re.M)
                    self.assertEqual(len(matches), 1, n)
                    return matches[0]
                meta = block(self.meta, rf"struct {n}Meta\n\{{[\s\S]*?^\}};")
                load = block(self.load, rf"struct {n}LoadInfo\n\{{[\s\S]*?^\}};")
                entry = block(self.structure, rf"struct {n}Entry\n\{{[\s\S]*?^\}};")
                table = block(self.schema, rf"CREATE TABLE `{s['table']}` \([\s\S]*?\n\) ENGINE")
                self.assertIn("0x" + s["newHash"], meta)
                self.assertIn(f"Fields[{s['metaCount']}]", meta)
                self.assertIn(f".FieldCount         = {s['metaCount']},", meta)
                self.assertIn(f".FileFieldCount     = {s['metaCount']},", meta)
                self.assertIn(f"{s['cpp']} {s['field']};", entry)
                self.assertIn(f"`{s['field']}` {s['sqltype']} ", table)
                actual = re.findall(r'\.Name = "([^"]+)"', load)
                self.assertEqual(actual, s["cols"])
                self.assertIn(f"Fields, {len(s['cols'])},", load)
                q = self.queries.split("// " + n + ".db2", 1)[1].split("\n    //", 1)[0]
                literals = re.findall(r'"([^"]*)"', q)
                self.assertIn("SELECT " + ", ".join(s["cols"]) + " FROM " + s["table"], "".join(literals))

if __name__ == "__main__":
    unittest.main()
