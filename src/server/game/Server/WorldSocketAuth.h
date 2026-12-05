/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 */
#ifndef TRINITYCORE_WORLD_SOCKET_AUTH_H
#define TRINITYCORE_WORLD_SOCKET_AUTH_H

#include "CryptoHash.h"
#include "HMAC.h"
#include <array>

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
}

#endif // TRINITYCORE_WORLD_SOCKET_AUTH_H
