/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 */
#include "tc_catch2.h"
#include "ClientBuildInfo.h"

TEST_CASE("Exact build authentication metadata lookup never substitutes a variant", "[Auth][ClientBuild][71240]")
{
    using namespace ClientBuild;
    // Synthetic metadata only. The zero-initialized test key is never used for
    // authentication and is not a real key for any client build.
    VariantId const retailWindows{ Platform::Win_x86, Arch::x64, Type::Retail };
    Info info{};
    info.Build = 71240;
    REQUIRE(FindAuthKey(nullptr, retailWindows) == nullptr);
    REQUIRE(FindAuthKey(&info, retailWindows) == nullptr);

    info.AuthKeys.push_back(AuthKey{ {Platform::Mac_x86, Arch::x64, Type::Retail}, {} });
    info.AuthKeys.push_back(AuthKey{ {Platform::Win_x86, Arch::Arm64, Type::Retail}, {} });
    info.AuthKeys.push_back(AuthKey{ {Platform::Win_x86, Arch::x64, Type::RetailChina}, {} });
    REQUIRE(FindAuthKey(&info, retailWindows) == nullptr);

    info.AuthKeys.push_back(AuthKey{retailWindows, {}});
    REQUIRE(FindAuthKey(&info, retailWindows) == &info.AuthKeys.back());
    REQUIRE(FindAuthKey(&info, {Platform::Win_x64, Arch::x64, Type::Retail}) == nullptr);
    REQUIRE(FindAuthKey(&info, {Platform::Win_x86, Arch::x64, Type::Ptr}) == nullptr);
}
