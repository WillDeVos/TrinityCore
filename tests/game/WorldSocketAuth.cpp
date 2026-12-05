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

namespace
{
struct FakeContinuedSession
{
    SessionKey DerivedKey {};
    uint64 ConnectionKey = 0x1122334455667788ULL;
    std::array<uint8, 32> Local {};
    std::array<uint8, 32> Server {};
    std::array<uint8, 32> Seed {};

    FakeContinuedSession()
    {
        for (std::size_t i = 0; i < DerivedKey.size(); ++i)
            DerivedKey[i] = uint8(i);
        for (std::size_t i = 0; i < Local.size(); ++i)
        {
            Local[i] = uint8(i);
            Server[i] = uint8(32 + i);
            Seed[i] = uint8(64 + i);
        }
    }

    auto Proof() const
    {
        return Trinity::WorldSocketAuth::CalculateAuthContinuedSessionProof(
            DerivedKey, ConnectionKey, Local, Server, Seed);
    }
};
}

TEST_CASE("WorldSocket continued-session 40-byte derived key and connection-key order match independent vector", "[WorldSocket][71240][Auth]")
{
    // Python: hmac.new(bytes(range(40)), struct.pack("<Q", 0x1122334455667788)
    //     + bytes(range(96)), hashlib.sha512).digest()
    FakeContinuedSession fake;
    static_assert(SESSION_KEY_LENGTH == 40);
    static_assert(WorldPackets::Auth::AuthContinuedSession::DigestLength == 24);
    std::array<uint8, 64> expected = {
        0x98, 0xF9, 0xAA, 0x54, 0x1E, 0x35, 0xB5, 0x7D,
        0x9F, 0x60, 0x50, 0x27, 0x4B, 0x6A, 0x99, 0xC2,
        0xAE, 0xC1, 0x89, 0x1D, 0x6C, 0x03, 0x1A, 0xAB,
        0xE6, 0x47, 0xDE, 0x25, 0x2B, 0xDE, 0xA8, 0x5D,
        0x54, 0x37, 0xB5, 0x65, 0x17, 0x85, 0x26, 0xEE,
        0x2C, 0x1D, 0x9C, 0xA1, 0x5E, 0xCD, 0x2A, 0x7F,
        0x72, 0xFA, 0x99, 0x19, 0xD6, 0x4D, 0x2B, 0x6D,
        0xFD, 0xDB, 0xC6, 0x83, 0x4A, 0x72, 0x32, 0x09
    };
    auto actual = fake.Proof();
    REQUIRE(actual == expected);
    REQUIRE(std::equal(actual.begin(),
                       actual.begin() + WorldPackets::Auth::AuthContinuedSession::DigestLength,
                       expected.begin()));
}

TEST_CASE("WorldSocket continued-session proof binds connection key, session key, challenges and seed", "[WorldSocket][71240][Auth]")
{
    FakeContinuedSession original;
    auto reference = original.Proof();
    auto differsInWireProof = [&](FakeContinuedSession const& candidate)
    {
        auto check = candidate.Proof();
        return !std::equal(reference.begin(),
                           reference.begin() + WorldPackets::Auth::AuthContinuedSession::DigestLength,
                           check.begin());
    };
    SECTION("derived session key")
    {
        auto changed = original;
        changed.DerivedKey[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("connection key")
    {
        auto changed = original;
        changed.ConnectionKey ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("client challenge")
    {
        auto changed = original;
        changed.Local[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("server challenge")
    {
        auto changed = original;
        changed.Server[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
    SECTION("continued-session seed")
    {
        auto changed = original;
        changed.Seed[0] ^= 0x01;
        REQUIRE(differsInWireProof(changed));
    }
}
