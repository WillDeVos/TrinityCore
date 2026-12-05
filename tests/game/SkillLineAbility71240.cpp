/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 */
#include "tc_catch2.h"
#include "DB2Metadata.h"
#include "DB2Structure.h"
#include "DB2LoadInfo.h"
#include <cstdint>

TEST_CASE("71240 SkillLineAbility runtime structure matches metadata and hotfix projection", "[DB2][71240]")
{
    DB2Meta const& meta = SkillLineAbilityMeta::Instance;
    REQUIRE(meta.LayoutHash == 0x224F7EA0);
    REQUIRE(meta.GetDbFieldCount() == 20);
    REQUIRE(meta.GetRecordSize() == sizeof(SkillLineAbilityEntry));
    REQUIRE(std::size(SkillLineAbilityLoadInfo::Fields) == 20);
    REQUIRE(meta.IsSignedField(3) == false);
    REQUIRE(ChrRacesCreateScreenIconMeta::Instance.IsSignedField(1) == false);
    SkillLineAbilityEntry entry{};
    auto first = reinterpret_cast<std::uintptr_t>(&entry.Field_5_5_4_67090_014);
    auto next = reinterpret_cast<std::uintptr_t>(&entry.RaceMask);
    REQUIRE(next - first == 2 * sizeof(int32));
    REQUIRE(entry.Field_5_5_4_67090_014.size() == 2);
}
