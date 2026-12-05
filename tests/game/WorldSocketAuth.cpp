/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 */
#include "tc_catch2.h"
#include "AuthenticationPackets.h"
#include "WorldSocketAuth.h"
#include <algorithm>
#include <array>

namespace
{
struct FakeAuthData
{
    std::array<uint8, 64> AccountKey {};
    std::array<uint8, 16> BuildKey {};
    std::array<uint8, 32> Local {};
    std::array<uint8, 32> Server {};
    std::array<uint8, 32> Seed {};

    FakeAuthData()
    {
        for (std::size_t i = 0; i < AccountKey.size(); ++i)
            AccountKey[i] = uint8(i);
        for (std::size_t i = 0; i < BuildKey.size(); ++i)
            BuildKey[i] = uint8(0xA0 + i);
        for (std::size_t i = 0; i < Local.size(); ++i)
        {
            Local[i] = uint8(i);
            Server[i] = uint8(i + 32);
            Seed[i] = uint8(i + 64);
        }
    }

    auto Proof() const
    {
        return Trinity::WorldSocketAuth::CalculateAuthSessionProof(
            AccountKey, BuildKey, Local, Server, Seed);
    }
};
}

TEST_CASE("WorldSocket synthetic SHA512 HMAC proof matches independent vector", "[WorldSocket][71240][Auth]")
{
    // Reference independently calculated with Python stdlib
    // hmac.new(sha512(AccountKey || BuildKey), Local || Server || Seed, sha512).
    // All bytes are synthetic: this is NOT a valid client build-auth key.
    FakeAuthData fake;
    static_assert(std::tuple_size_v<decltype(fake.AccountKey)> == 64);
    std::array<uint8, 64> expected = {
        0x66, 0xF1, 0xE5, 0x3E, 0xFD, 0xA4, 0xCE, 0x71,
        0xEA, 0x63, 0x9A, 0xE4, 0x79, 0x84, 0x5E, 0x28,
        0x47, 0x29, 0x3D, 0x35, 0xB8, 0xFF, 0x31, 0x59,
        0x9E, 0x55, 0xE5, 0x60, 0x88, 0xB7, 0xA2, 0x60,
        0x53, 0xCB, 0x8E, 0xCB, 0x9D, 0x21, 0xE0, 0x0A,
        0xBC, 0xB4, 0xF6, 0x45, 0x5A, 0x87, 0x8E, 0xC7,
        0x04, 0xE2, 0xE7, 0x87, 0xAF, 0x20, 0x3E, 0x8B,
        0x59, 0x3F, 0x44, 0xA4, 0xB3, 0x77, 0x6A, 0xD4
    };
    static_assert(WorldPackets::Auth::AuthSession::DigestLength == 24);
    auto actual = fake.Proof();
    REQUIRE(actual == expected);
    REQUIRE(std::equal(actual.begin(),
                       actual.begin() + WorldPackets::Auth::AuthSession::DigestLength,
                       expected.begin()));
}

TEST_CASE("WorldSocket authentication proof depends on exact key, challenges, seed", "[WorldSocket][71240][Auth]")
{
    FakeAuthData original;
    auto reference = original.Proof();
    auto differsInWireProof = [&](FakeAuthData const& candidate)
    {
        auto check = candidate.Proof();
        return !std::equal(reference.begin(),
                           reference.begin() + WorldPackets::Auth::AuthSession::DigestLength,
                           check.begin());
    };

    SECTION("account session key")
    {
        FakeAuthData changed = original;
        changed.AccountKey[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("build auth key")
    {
        FakeAuthData changed = original;
        changed.BuildKey[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("local challenge")
    {
        FakeAuthData changed = original;
        changed.Local[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("server challenge")
    {
        FakeAuthData changed = original;
        changed.Server[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("auth check seed")
    {
        FakeAuthData changed = original;
        changed.Seed[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
}
