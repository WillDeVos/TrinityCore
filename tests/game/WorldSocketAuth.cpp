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


namespace
{
struct FakeTrafficKeySchedule
{
    std::array<uint8, 64> Account {};
    std::array<uint8, 32> Local {};
    std::array<uint8, 32> Server {};
    std::array<uint8, 32> SessionSeed {};
    std::array<uint8, 32> EncryptionSeed {};

    FakeTrafficKeySchedule()
    {
        for (std::size_t i = 0; i < Account.size(); ++i)
            Account[i] = uint8(i);
        for (std::size_t i = 0; i < Local.size(); ++i)
        {
            Local[i] = uint8(i);
            Server[i] = uint8(i + 32);
            SessionSeed[i] = uint8(i + 64);
            EncryptionSeed[i] = uint8(i + 96);
        }
    }

    SessionKey DeriveSession() const
    {
        return Trinity::WorldSocketAuth::DeriveSessionKey(Account, Local, Server, SessionSeed);
    }

    std::array<uint8, 32> DeriveEncryption() const
    {
        return Trinity::WorldSocketAuth::DeriveEncryptionKey(DeriveSession(), Local, Server, EncryptionSeed);
    }
};
}

TEST_CASE("WorldSocket real 40-byte session schedule and 32-byte packet key match independent SHA512 vectors", "[WorldSocket][71240][Auth]")
{
    // Independent Python hashlib/hmac vector using wholly synthetic inputs.
    // Key schedule: SHA512(Account) -> HMAC(server||local||sessionSeed) ->
    // SHA512-half-mixer -> 40-byte SessionKey; then
    // HMAC(SessionKey, local||server||encryptionSeed)[:32].
    FakeTrafficKeySchedule fake;
    std::array<uint8, 40> expectedSession = { 0x47, 0x57, 0x6C, 0x55, 0xF4, 0x2C, 0x5C, 0xDA, 0x51, 0x32, 0xD7, 0x48, 0x35, 0xC5, 0x33, 0xCE, 0xEE, 0xB1, 0xE9, 0x87, 0x7B, 0xF0, 0x88, 0xFF, 0xEF, 0xFE, 0x2E, 0x61, 0xA6, 0xA4, 0x7B, 0x40, 0x0F, 0x53, 0xCE, 0xCC, 0xED, 0xB9, 0x3E, 0x22 };
    std::array<uint8, 32> expectedEncryption = { 0x04, 0xDA, 0xDB, 0x27, 0x46, 0x20, 0xFB, 0x68, 0x12, 0x7A, 0x98, 0xBA, 0x93, 0x3D, 0x2B, 0x88, 0x3E, 0x67, 0x49, 0x60, 0x48, 0x27, 0xFA, 0x1A, 0x51, 0x99, 0x07, 0x89, 0x79, 0x67, 0xF5, 0xE6 };
    static_assert(SESSION_KEY_LENGTH == 40);
    REQUIRE(fake.DeriveSession() == expectedSession);
    REQUIRE(fake.DeriveEncryption() == expectedEncryption);

    SessionKey continuedKey {};
    for (std::size_t i = 0; i < continuedKey.size(); ++i)
        continuedKey[i] = uint8(i);
    std::array<uint8, 32> expectedContinuedEncryption = { 0x0E, 0xB8, 0x6F, 0xCE, 0x54, 0xA5, 0xD5, 0x39, 0xB4, 0x94, 0xF0, 0xAF, 0xAE, 0xFF, 0xBC, 0x00, 0x27, 0x58, 0x43, 0x43, 0xE7, 0xBA, 0x50, 0x09, 0x89, 0x17, 0x21, 0x04, 0xD9, 0x5D, 0xCD, 0x54 };
    REQUIRE(Trinity::WorldSocketAuth::DeriveEncryptionKey(continuedKey, fake.Local, fake.Server, fake.EncryptionSeed)
        == expectedContinuedEncryption);
}

TEST_CASE("WorldSocket traffic keys bind every actual input rather than a guessed 71240 key", "[WorldSocket][71240][Auth]")
{
    FakeTrafficKeySchedule baseline;
    SessionKey const session = baseline.DeriveSession();
    auto const encrypted = baseline.DeriveEncryption();

    SECTION("64-byte account session key")
    {
        auto changed = baseline;
        changed.Account[63] ^= 0x80;
        REQUIRE(changed.DeriveSession() != session);
        REQUIRE(changed.DeriveEncryption() != encrypted);
    }
    SECTION("local challenge")
    {
        auto changed = baseline;
        changed.Local[10] ^= 0x40;
        REQUIRE(changed.DeriveSession() != session);
        REQUIRE(changed.DeriveEncryption() != encrypted);
    }
    SECTION("server challenge")
    {
        auto changed = baseline;
        changed.Server[5] ^= 0x20;
        REQUIRE(changed.DeriveSession() != session);
        REQUIRE(changed.DeriveEncryption() != encrypted);
    }
    SECTION("session key seed")
    {
        auto changed = baseline;
        changed.SessionSeed[0] ^= 1;
        REQUIRE(changed.DeriveSession() != session);
        REQUIRE(changed.DeriveEncryption() != encrypted);
    }
    SECTION("encryption seed affects traffic key, not session key")
    {
        auto changed = baseline;
        changed.EncryptionSeed[31] ^= 1;
        REQUIRE(changed.DeriveSession() == session);
        REQUIRE(changed.DeriveEncryption() != encrypted);
    }
    SECTION("encryption key binds session key")
    {
        auto changedSession = session;
        changedSession[39] ^= 1;
        REQUIRE(Trinity::WorldSocketAuth::DeriveEncryptionKey(changedSession, baseline.Local, baseline.Server, baseline.EncryptionSeed) != encrypted);
    }
}
