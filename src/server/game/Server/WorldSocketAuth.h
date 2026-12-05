/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 */
#ifndef TRINITYCORE_WORLD_SOCKET_AUTH_H
#define TRINITYCORE_WORLD_SOCKET_AUTH_H

#include "AuthDefines.h"
#include "CryptoHash.h"
#include "HMAC.h"
#include "SessionKeyGenerator.h"
#include <algorithm>
#include <array>
#include <bit>

namespace Trinity::WorldSocketAuth
{
// Extracted directly from the production WorldSocket authentication callback,
// not from a guessed 71240 client key. The key must be independently sourced
// from the *exact* build/variant's build_auth_key row; the caller checks that
// the key exists before calling this function. Do not invent a fallback key.
//
// Both the account session key and the 16-byte variant key have exact lengths.
// Full HMAC-SHA512 is returned; the current AuthSession wire proof is the
// leading 24 bytes. This helper never opens a socket or exports secrets.
inline Crypto::HMAC_SHA512::Digest CalculateAuthSessionProof(
    std::array<uint8, 64> const& accountSessionKey,
    std::array<uint8, 16> const& buildAuthKey,
    std::array<uint8, 32> const& clientChallenge,
    std::array<uint8, 32> const& serverChallenge,
    std::array<uint8, 32> const& authCheckSeed)
{
    Crypto::SHA512 hash;
    hash.UpdateData(accountSessionKey);
    hash.UpdateData(buildAuthKey);
    hash.Finalize();

    Crypto::HMAC_SHA512 proof(hash.GetDigest());
    proof.UpdateData(clientChallenge);
    proof.UpdateData(serverChallenge);
    proof.UpdateData(authCheckSeed);
    proof.Finalize();
    return proof.GetDigest();
}

 // The continued-session (instance/world socket) proof is *not* derived from
 // build_auth_key. It uses the 40-byte derived session key established by the
 // earlier successful primary connection. Never substitute the 64-byte bnet key.
inline Crypto::HMAC_SHA512::Digest CalculateAuthContinuedSessionProof(
    SessionKey const& derivedSessionKey,
    uint64 connectionKey,
    std::array<uint8, 32> const& clientChallenge,
    std::array<uint8, 32> const& serverChallenge,
    std::array<uint8, 32> const& continuedSessionSeed)
{
    // Match the existing WorldSocket wire serialization. All supported
    // Win-x64, Linux-x64 and macOS-arm64 targets are little-endian.
    static_assert(std::endian::native == std::endian::little);
    Crypto::HMAC_SHA512 proof(derivedSessionKey);
    proof.UpdateData(reinterpret_cast<uint8 const*>(&connectionKey), sizeof(connectionKey));
    proof.UpdateData(clientChallenge);
    proof.UpdateData(serverChallenge);
    proof.UpdateData(continuedSessionSeed);
    proof.Finalize();
    return proof.GetDigest();
}


 // Exact primary-session key schedule from WorldSocket::HandleAuthSessionCallback:
 // this is not the variant-specific build_auth_key and contains no 71240 key.
 // IMPORTANT: the server challenge is signed before the client challenge here,
 // unlike the primary AuthSession proof and the encryption-key derivation.
inline SessionKey DeriveSessionKey(
    std::array<uint8, 64> const& accountSessionKey,
    std::array<uint8, 32> const& clientChallenge,
    std::array<uint8, 32> const& serverChallenge,
    std::array<uint8, 32> const& sessionKeySeed)
{
    Crypto::SHA512 keyData;
    keyData.UpdateData(accountSessionKey);
    keyData.Finalize();

    Crypto::HMAC_SHA512 sessionKeyHmac(keyData.GetDigest());
    sessionKeyHmac.UpdateData(serverChallenge);
    sessionKeyHmac.UpdateData(clientChallenge);
    sessionKeyHmac.UpdateData(sessionKeySeed);
    sessionKeyHmac.Finalize();

    SessionKey derivedSessionKey {};
    SessionKeyGenerator<Crypto::SHA512> generator(sessionKeyHmac.GetDigest());
    generator.Generate(derivedSessionKey.data(), SESSION_KEY_LENGTH);
    return derivedSessionKey;
}

// This key authenticates/encrypts subsequent packet traffic, so its exact
// 32-byte truncation and order matter before numeric CMSGs can be decoded.
// It is used by both realm and continued instance sockets.
inline std::array<uint8, 32> DeriveEncryptionKey(
    SessionKey const& derivedSessionKey,
    std::array<uint8, 32> const& clientChallenge,
    std::array<uint8, 32> const& serverChallenge,
    std::array<uint8, 32> const& encryptionKeySeed)
{
    Crypto::HMAC_SHA512 encryptionHmac(derivedSessionKey);
    encryptionHmac.UpdateData(clientChallenge);
    encryptionHmac.UpdateData(serverChallenge);
    encryptionHmac.UpdateData(encryptionKeySeed);
    encryptionHmac.Finalize();

    std::array<uint8, 32> encryptionKey {};
    std::copy_n(encryptionHmac.GetDigest().begin(), encryptionKey.size(), encryptionKey.begin());
    return encryptionKey;
}

}

#endif // TRINITYCORE_WORLD_SOCKET_AUTH_H
