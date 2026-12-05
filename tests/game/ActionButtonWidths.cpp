/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 */
#include "tc_catch2.h"
#include "ObjectMgr.h"
#include "Player.h"
#include <type_traits>

// Real server types, rather than a replacement test model.
static_assert(std::is_same_v<ActionButtonList::key_type, uint16>);
static_assert(std::is_same_v<decltype(&Player::AddActionButton), ActionButton* (Player::*)(uint16, uint64, uint8)>);
static_assert(std::is_same_v<decltype(&Player::RemoveActionButton), void (Player::*)(uint16)>);
static_assert(std::is_same_v<decltype(&Player::GetActionButton), ActionButton const* (Player::*)(uint16)>);
static_assert(std::is_same_v<decltype(&Player::IsActionButtonDataValid), bool (Player::*)(uint16, uint64, uint8) const>);
static_assert(std::is_same_v<decltype(PlayerCreateInfoAction::button), uint16>);
static_assert(std::is_same_v<decltype(PlayerCreateInfoAction::action), uint64>);

TEST_CASE("Action button storage does not alias slots separated by 256", "[Player][ActionButton]")
{
    // Storage only: this does not assert that slot 256 is a valid player slot.
    ActionButtonList buttons;
    buttons[uint16(0)].SetActionAndType(42, ACTION_BUTTON_ITEM);
    buttons[uint16(256)].SetActionAndType(43, ACTION_BUTTON_ITEM);
    REQUIRE(buttons.size() == 2);
    REQUIRE(buttons.at(0).GetAction() == 42);
    REQUIRE(buttons.at(256).GetAction() == 43);
    REQUIRE(MAX_ACTION_BUTTONS == 180);
}

TEST_CASE("Player creation action preserves high action bits and slot width", "[Player][ActionButton]")
{
    constexpr uint64 id = 0x00123456ABCDEF01ULL;
    PlayerCreateInfoAction initial(uint16(257), id, uint8(ACTION_BUTTON_OUTFIT));
    REQUIRE(initial.button == 257);
    REQUIRE(initial.action == id);
    REQUIRE(initial.type == uint8(ACTION_BUTTON_OUTFIT));

    ActionButton stored;
    stored.SetActionAndType(initial.action, ActionButtonType(initial.type));
    REQUIRE(stored.GetAction() == id);
    REQUIRE(stored.GetType() == ACTION_BUTTON_OUTFIT);
}
