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
    std::array<uint8, 40> AccountKey {};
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
    std::array<uint8, 64> expected = {
        0x8B, 0xD5, 0x03, 0x38, 0x9D, 0x36, 0x46, 0xC5,
        0x2B, 0x4A, 0x0B, 0x2D, 0x65, 0x6C, 0xA1, 0x41,
        0xF4, 0xC2, 0xA6, 0x42, 0x29, 0x9A, 0xEA, 0x7B,
        0x7A, 0x1F, 0x76, 0xEE, 0xDB, 0x19, 0xD5, 0xB4,
        0x55, 0x70, 0xB6, 0x58, 0x1F, 0x0D, 0xBF, 0x4E,
        0x36, 0x08, 0x01, 0x75, 0x18, 0xDF, 0xCC, 0x6B,
        0xFB, 0x53, 0x2D, 0xE5, 0xFE, 0x14, 0x59, 0xC5,
        0xFB, 0x27, 0x56, 0xCA, 0x06, 0x25, 0x80, 0x9A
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
