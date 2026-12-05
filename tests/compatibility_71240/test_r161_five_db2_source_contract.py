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
  },
  {
    "name": "AreaTable",
    "table": "area_table",
    "newHash": "9995B797",
    "field": "ExplorationLevel",
    "cpp": "int8",
    "sqltype": "tinyint",
    "cols": [
      "ID",
      "ZoneName",
      "AreaName",
      "ContinentID",
      "ParentAreaID",
      "AreaBit",
      "SoundProviderPref",
      "SoundProviderPrefUnderwater",
      "AmbienceID",
      "UwAmbience",
      "ZoneMusic",
      "UwZoneMusic",
      "ExplorationLevel",
      "IntroSound",
      "UwIntroSound",
      "FactionGroupMask",
      "AmbientMultiplier",
      "MountFlags",
      "PvpCombatWorldStateID",
      "WildBattlePetLevelMin",
      "WildBattlePetLevelMax",
      "WindSettingsID",
      "ContentTuningID",
      "Flags1",
      "Flags2",
      "LiquidTypeID1",
      "LiquidTypeID2",
      "LiquidTypeID3",
      "LiquidTypeID4"
    ],
    "metaCount": 24
  },
  {
    "name": "CurrencyTypes",
    "table": "currency_types",
    "newHash": "EBEAF439",
    "field": "MaxQtyCurveID",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "Name",
      "Description",
      "CategoryID",
      "InventoryIconFileID",
      "SpellWeight",
      "SpellCategory",
      "MaxQty",
      "MaxEarnablePerWeek",
      "Quality",
      "FactionID",
      "ItemGroupSoundsID",
      "XpQuestDifficulty",
      "AwardConditionID",
      "MaxQtyWorldStateID",
      "RechargingAmountPerCycle",
      "RechargingCycleDurationMS",
      "AccountTransferPercentage",
      "MaxQtyCurveID",
      "OrderIndex",
      "RecraftReagentCountPercentage",
      "OrderSource",
      "MCRCurrencyID",
      "Flags1",
      "Flags2"
    ],
    "metaCount": 23
  },
  {
    "name": "Map",
    "table": "map",
    "newHash": "D43AFAC3",
    "field": "OceanLiquidTypeID",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "Directory",
      "MapName",
      "MapDescription0",
      "MapDescription1",
      "PvpShortDescription",
      "PvpLongDescription",
      "CorpseX",
      "CorpseY",
      "MapType",
      "InstanceType",
      "ExpansionID",
      "AreaTableID",
      "LoadingScreenID",
      "TimeOfDayOverride",
      "ParentMapID",
      "CosmeticParentMapID",
      "TimeOffset",
      "MinimapIconScale",
      "CorpseMapID",
      "MaxPlayers",
      "WindSettingsID",
      "ZmpFileDataID",
      "WdtFileDataID",
      "OceanLiquidTypeID",
      "NavigationMaxDistance",
      "PreloadFileDataID",
      "Flags1",
      "Flags2",
      "Flags3"
    ],
    "metaCount": 26
  },
  {
    "name": "TraitCurrency",
    "table": "trait_currency",
    "newHash": "A8B0874B",
    "field": "SourcedMax",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "Type",
      "CurrencyTypesID",
      "Flags",
      "Icon",
      "PlayerDataElementAccountID",
      "PlayerDataElementCharacterID",
      "SourcedMax"
    ],
    "metaCount": 8
  },
  {
    "name": "CharacterLoadout",
    "table": "character_loadout",
    "newHash": "713CE8BB",
    "field": "Field_1_60_1_69876_003",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "ChrClassID",
      "Purpose",
      "ItemContext",
      "Field_1_60_1_69876_003",
      "RaceMask1",
      "RaceMask2"
    ],
    "metaCount": 5
  },
  {
    "name": "Faction",
    "table": "faction",
    "newHash": "6D443C38",
    "field": "RenownThresholdCurveID",
    "cpp": "int32",
    "sqltype": "int",
    "cols": [
      "ID",
      "Name",
      "Description",
      "ReputationIndex",
      "ParentFactionID",
      "Expansion",
      "FriendshipRepID",
      "Flags",
      "ParagonFactionID",
      "RenownFactionID",
      "RenownCurrencyID",
      "RenownThresholdCurveID",
      "ReputationClassMask1",
      "ReputationClassMask2",
      "ReputationClassMask3",
      "ReputationClassMask4",
      "ReputationFlags1",
      "ReputationFlags2",
      "ReputationFlags3",
      "ReputationFlags4",
      "ReputationBase1",
      "ReputationBase2",
      "ReputationBase3",
      "ReputationBase4",
      "ReputationMax1",
      "ReputationMax2",
      "ReputationMax3",
      "ReputationMax4",
      "ParentFactionMod1",
      "ParentFactionMod2",
      "ParentFactionCap1",
      "ParentFactionCap2",
      "ReputationRaceMask11",
      "ReputationRaceMask12",
      "ReputationRaceMask21",
      "ReputationRaceMask22",
      "ReputationRaceMask31",
      "ReputationRaceMask32",
      "ReputationRaceMask41",
      "ReputationRaceMask42"
    ],
    "metaCount": 21
  },
  {
    "name": "Item",
    "table": "item",
    "newHash": "9A2A4834",
    "field": "ItemPetFoodID",
    "cpp": "int32",
    "sqltype": "int",
    "metaCount": 16,
    "cols": [
      "ID",
      "ClassID",
      "SubclassID",
      "Material",
      "InventoryType",
      "SheatheType",
      "ItemPetFoodID",
      "SoundOverrideSubclassID",
      "IconFileDataID",
      "ItemGroupSoundsID",
      "ContentTuningID",
      "ModifiedCraftingReagentItemID",
      "AmmunitionType",
      "CraftingQualityID",
      "ItemSquishEraID",
      "RecraftReagentCountPercentage",
      "OrderSource"
    ]
  },
  {
    "name": "ItemSparse",
    "table": "item_sparse",
    "newHash": "6FCC3191",
    "field": "AmmunitionType",
    "cpp": "uint8",
    "sqltype": "tinyint unsigned",
    "metaCount": 68,
    "cols": [
      "ID",
      "Description",
      "Display3",
      "Display2",
      "Display1",
      "Display",
      "ExpansionID",
      "DmgVariance",
      "LimitCategory",
      "DurationInInventory",
      "QualityModifier",
      "BagFamily",
      "StartQuestID",
      "LanguageID",
      "ItemRange",
      "StatPercentageOfSocket1",
      "StatPercentageOfSocket2",
      "StatPercentageOfSocket3",
      "StatPercentageOfSocket4",
      "StatPercentageOfSocket5",
      "StatPercentageOfSocket6",
      "StatPercentageOfSocket7",
      "StatPercentageOfSocket8",
      "StatPercentageOfSocket9",
      "StatPercentageOfSocket10",
      "StatPercentEditor1",
      "StatPercentEditor2",
      "StatPercentEditor3",
      "StatPercentEditor4",
      "StatPercentEditor5",
      "StatPercentEditor6",
      "StatPercentEditor7",
      "StatPercentEditor8",
      "StatPercentEditor9",
      "StatPercentEditor10",
      "StatModifierBonusStat1",
      "StatModifierBonusStat2",
      "StatModifierBonusStat3",
      "StatModifierBonusStat4",
      "StatModifierBonusStat5",
      "StatModifierBonusStat6",
      "StatModifierBonusStat7",
      "StatModifierBonusStat8",
      "StatModifierBonusStat9",
      "StatModifierBonusStat10",
      "Stackable",
      "MaxCount",
      "MinReputation",
      "RequiredAbility",
      "AllowableRace1",
      "AllowableRace2",
      "SellPrice",
      "BuyPrice",
      "VendorStackCount",
      "PriceVariance",
      "PriceRandomValue",
      "Flags1",
      "Flags2",
      "Flags3",
      "Flags4",
      "Flags5",
      "FactionRelated",
      "ModifiedCraftingReagentItemID",
      "ContentTuningID",
      "PlayerLevelToItemLevelCurveID",
      "ItemLevelOffsetCurveID",
      "ItemLevelOffsetItemLevel",
      "ItemSquishEraID",
      "ItemNameDescriptionID",
      "RequiredTransmogHoliday",
      "RequiredHoliday",
      "GemProperties",
      "SocketMatchEnchantmentId",
      "TotemCategoryID",
      "InstanceBound",
      "ZoneBound1",
      "ZoneBound2",
      "ItemSet",
      "LockID",
      "PageID",
      "ItemDelay",
      "MinFactionID",
      "RequiredSkillRank",
      "RequiredSkill",
      "ItemLevel",
      "AllowableClass",
      "ArtifactID",
      "SpellWeight",
      "SpellWeightCategory",
      "SocketType1",
      "SocketType2",
      "SocketType3",
      "SheatheType",
      "Material",
      "PageMaterialID",
      "Bonding",
      "DamageDamageType",
      "ContainerSlots",
      "RequiredPVPMedal",
      "RequiredPVPRank",
      "RequiredLevel",
      "InventoryType",
      "OverallQualityID",
      "AmmunitionType"
    ]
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

    def test_exact_thirteen_source_surfaces(self):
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

    def test_item_71240_renames_existing_byte_without_changing_width(self):
        for source in (self.load, self.structure, self.queries, self.schema):
            self.assertNotIn("Unknown1200", source)
        item_load = re.search(r"struct ItemLoadInfo\\n\\{[\\s\\S]*?^\\};", self.load, re.M).group()
        columns = re.findall(r'\\.Name = "([^"]+)"', item_load)
        self.assertEqual(columns.index("ItemPetFoodID"), columns.index("SheatheType") + 1)
        self.assertEqual(columns.count("AmmunitionType"), 1)
        self.assertEqual(columns.count("ItemPetFoodID"), 1)

if __name__ == "__main__":
    unittest.main()
