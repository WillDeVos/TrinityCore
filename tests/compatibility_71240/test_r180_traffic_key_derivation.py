"""R180: independently calculate real server session + packet key schedule.

Vectors are synthetic; never claim an original 71240 build_auth_key/opcode.
"""
import hashlib
import hmac
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_SESSION = "47576c55f42c5cda5132d74835c533ceeeb1e9877bf088ffeffe2e61a6a47b400f53ceccedb93e22"
EXPECTED_ENCRYPTION = "04dadb274620fb68127a98ba933d2b883e6749604827fa1a519907897967f5e6"
EXPECTED_CONTINUED_ENCRYPTION = "0eb86fce54a5d539b494f0afaeffbc0027584343e7ba500989172104d95dcd54"


def session_and_encryption_keys(account, client, server, session_seed, encryption_seed):
    first = hashlib.sha512(account).digest()
    h = hmac.new(first, server + client + session_seed, hashlib.sha512).digest()
    h1 = hashlib.sha512(h[:32]).digest()
    h2 = hashlib.sha512(h[32:]).digest()
    mixed = hashlib.sha512(h1 + bytes(64) + h2).digest()
    session = mixed[:40]
    encryption = hmac.new(session, client + server + encryption_seed, hashlib.sha512).digest()[:32]
    return session, encryption


class NativeTrafficKeySchedule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.header = (ROOT / "src/server/game/Server/WorldSocketAuth.h").read_text(encoding="utf-8")
        cls.socket = (ROOT / "src/server/game/Server/WorldSocket.cpp").read_text(encoding="utf-8")
        cls.native = (ROOT / "tests/game/WorldSocketAuth.cpp").read_text(encoding="utf-8")

    def test_independent_sha512_key_mixer_and_encryption_vectors(self):
        account = bytes(range(64))
        client = bytes(range(32))
        server = bytes(range(32, 64))
        session_seed = bytes(range(64, 96))
        encryption_seed = bytes(range(96, 128))
        session, encryption = session_and_encryption_keys(
            account, client, server, session_seed, encryption_seed)
        self.assertEqual(len(session), 40)
        self.assertEqual(len(encryption), 32)
        self.assertEqual(session.hex(), EXPECTED_SESSION)
        self.assertEqual(encryption.hex(), EXPECTED_ENCRYPTION)
        continued = hmac.new(bytes(range(40)), client + server + encryption_seed,
                             hashlib.sha512).digest()[:32]
        self.assertEqual(continued.hex(), EXPECTED_CONTINUED_ENCRYPTION)

    def test_real_native_helper_maintains_different_handshake_input_orders(self):
        derivation = self.header.split("inline SessionKey DeriveSessionKey(", 1)[1].split(
            "inline std::array<uint8, 32> DeriveEncryptionKey(", 1)[0]
        encryption = self.header.split("inline std::array<uint8, 32> DeriveEncryptionKey(", 1)[1]
        self.assertIn("std::array<uint8, 64> const& accountSessionKey", derivation)
        self.assertIn("SessionKeyGenerator<Crypto::SHA512>", derivation)
        self.assertIn("generator.Generate(derivedSessionKey.data(), SESSION_KEY_LENGTH)", derivation)
        self.assertLess(derivation.index("UpdateData(serverChallenge)"),
                        derivation.index("UpdateData(clientChallenge)"))
        self.assertLess(derivation.index("UpdateData(clientChallenge)"),
                        derivation.index("UpdateData(sessionKeySeed)"))
        self.assertLess(encryption.index("UpdateData(clientChallenge)"),
                        encryption.index("UpdateData(serverChallenge)"))
        self.assertLess(encryption.index("UpdateData(serverChallenge)"),
                        encryption.index("UpdateData(encryptionKeySeed)"))
        self.assertIn("std::copy_n(encryptionHmac.GetDigest().begin(), encryptionKey.size()", encryption)

    def test_both_real_socket_callbacks_use_derived_packet_key(self):
        primary = self.socket.split("void WorldSocket::HandleAuthSessionCallback", 1)[1].split(
            "WorldSocket::ReadDataHandlerResult WorldSocket::HandleAuthContinuedSession", 1)[0]
        continued = self.socket.split("void WorldSocket::HandleAuthContinuedSessionCallback", 1)[1].split(
            "WorldSocket::ReadDataHandlerResult WorldSocket::HandleKeepAlive", 1)[0]
        self.assertIn("WorldSocketAuth::DeriveSessionKey(", primary)
        self.assertIn("account.Game.KeyData, authSession->LocalChallenge, _serverChallenge, SessionKeySeed", primary)
        for callback in (primary, continued):
            self.assertIn("WorldSocketAuth::DeriveEncryptionKey(", callback)
            self.assertIn("_sessionKey, authSession->LocalChallenge, _serverChallenge, EncryptionKeySeed", callback)
            self.assertNotIn("memcpy(_encryptKey.data()", callback)
            self.assertNotIn("encryptionHmac.UpdateData", callback)
        self.assertIn("0x47, 0x57, 0x6C, 0x55", self.native)
        self.assertIn("0x04, 0xDA, 0xDB, 0x27", self.native)
        self.assertIn("0x0E, 0xB8, 0x6F, 0xCE", self.native)


if __name__ == "__main__":
    unittest.main()
