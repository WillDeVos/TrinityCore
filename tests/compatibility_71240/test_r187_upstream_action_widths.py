"""Exact official 2026-12-05 upstream action-width regression contracts."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class UpstreamActionWidths(unittest.TestCase):
    def test_action_storage_and_public_api_keep_slot_width(self):
        h = read("src/server/game/Entities/Player/Player.h")
        self.assertIn("std::map<uint16, ActionButton> ActionButtonList", h)
        for method in ("AddActionButton", "RemoveActionButton", "GetActionButton",
                       "IsActionButtonDataValid"):
            self.assertIn(method + "(uint16 button", h)
        self.assertIn("#define MAX_ACTION_BUTTONS 180", h)

    def test_actual_character_load_and_save_paths_keep_slot_width(self):
        cpp = read("src/server/game/Entities/Player/Player.cpp")
        load = cpp.split("void Player::_LoadActions(", 1)[1]
        self.assertIn("uint16 button = fields[0].GetUInt16();", load)
        save = cpp.split("void Player::_SaveActions(", 1)[1].split("\nvoid Player::", 1)[0]
        self.assertEqual(save.count("stmt->setUInt16(3, itr->first);"), 2)
        self.assertEqual(save.count("stmt->setUInt16(1, itr->first);"), 1)
        self.assertNotRegex(save, r"setUInt8\([13], itr->first\)")
        self.assertIn("if (button >= MAX_ACTION_BUTTONS)", cpp)

    def test_initial_action_constructor_and_database_read_keep_64_bits(self):
        h = read("src/server/game/Globals/ObjectMgr.h")
        cpp = read("src/server/game/Globals/ObjectMgr.cpp")
        self.assertIn("PlayerCreateInfoAction(uint16 _button, uint64 _action, uint8 _type)", h)
        self.assertIn("PlayerCreateInfoAction(fields[2].GetUInt16(), fields[3].GetUInt64(), fields[4].GetUInt16())", cpp)

    def test_character_sql_base_and_update_agree(self):
        sql = read("sql/base/characters_database.sql")
        table = sql.split("CREATE TABLE `character_action` (", 1)[1].split(";", 1)[0]
        self.assertIn("`button` smallint unsigned NOT NULL DEFAULT '0'", table)
        migration = read("sql/updates/characters/master/2026_12_05_00_characters.sql")
        self.assertIn("MODIFY COLUMN `button` smallint UNSIGNED NOT NULL DEFAULT 0", migration)
        self.assertIn("('2026_12_05_00_characters.sql','A7BEA9ADA157FE409EBA4AF2FEBFC7DCACBF46E1'", sql)

    def test_world_migration_and_native_test_present(self):
        world = read("sql/updates/world/master/2026_12_05_00_world.sql")
        self.assertIn("MODIFY COLUMN `action` bigint NOT NULL DEFAULT 0", world)
        native = read("tests/game/ActionButtonWidths.cpp")
        self.assertIn("decltype(&Player::IsActionButtonDataValid)", native)
        self.assertIn("buttons[uint16(256)]", native)
        self.assertIn("0x00123456ABCDEF01ULL", native)

    def test_existing_wire_index_width_not_speculatively_changed(self):
        h = read("src/server/game/Server/Packets/SpellPackets.h")
        packet = h.split("class SetActionButton final", 1)[1].split("};", 1)[0]
        self.assertIn("uint8 Index = 0;", packet)
        self.assertIn("uint64 Action = 0;", packet)


if __name__ == "__main__":
    unittest.main()
