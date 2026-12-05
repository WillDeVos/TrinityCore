"""R179: exact continued-session (instance socket) protocol math, no game client."""
import hashlib
import hmac
from pathlib import Path
import re
import struct
import unittest

ROOT = Path(__file__).resolve().parents[2]
KNOWN = (
    "98f9aa541e35b57d9f6050274b6a99c2aec1891d6c031aabe647de252bdea85"
    "d5437b565178526ee2c1d9ca15ecd2a7f72fa9919d64d2b6dfddbc6834a723209"
)


class NativeContinuedSessionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.socket = (ROOT / "src/server/game/Server/WorldSocket.cpp").read_text(encoding="utf-8")
        cls.header = (ROOT / "src/server/game/Server/WorldSocketAuth.h").read_text(encoding="utf-8")
        cls.packets = (ROOT / "src/server/game/Server/Packets/AuthenticationPackets.h").read_text(encoding="utf-8")
        cls.keytype = (ROOT / "src/common/Cryptography/Authentication/AuthDefines.h").read_text(encoding="utf-8")
        cls.native = (ROOT / "tests/game/WorldSocketAuth.cpp").read_text(encoding="utf-8")

    def test_exact_derived_key_width_and_24_byte_continued_wire_proof(self):
        self.assertIn("SESSION_KEY_LENGTH = 40", self.keytype)
        self.assertIn("using SessionKey = std::array<uint8, SESSION_KEY_LENGTH>", self.keytype)
        p = self.packets.split("class AuthContinuedSession final", 1)[1]
        self.assertIn("static constexpr uint32 DigestLength = 24;", p)
        self.assertIn("CalculateAuthContinuedSessionProof(", self.header)
        self.assertIn("SessionKey const& derivedSessionKey", self.header)
        self.assertIn("uint64 connectionKey", self.header)
        self.assertIn("std::endian::native == std::endian::little", self.header)
        self.assertIn("Crypto::HMAC_SHA512 proof(derivedSessionKey)", self.header)

    def test_production_continued_socket_uses_typed_proof_and_constant_time(self):
        callback = self.socket.split("void WorldSocket::HandleAuthContinuedSessionCallback", 1)[1].split(
            "WorldSocket::ReadDataHandlerResult WorldSocket::HandleKeepAlive", 1
        )[0]
        self.assertIn("GetBinary<SESSION_KEY_LENGTH>()", callback)
        self.assertIn("WorldSocketAuth::CalculateAuthContinuedSessionProof", callback)
        self.assertIn("_sessionKey, authSession->Key, authSession->LocalChallenge, _serverChallenge, ContinuedSessionSeed", callback)
        self.assertIn("CRYPTO_memcmp(", callback)
        self.assertNotIn("memcmp(hmac.GetDigest()", callback)
        self.assertIn("DelayedCloseSocket()", callback)

    def test_independent_little_endian_connection_key_hmac_vector(self):
        derived = bytes(range(40))
        key = struct.pack("<Q", 0x1122334455667788)
        client = bytes(range(32))
        server = bytes(range(32, 64))
        seed = bytes(range(64, 96))
        reference = hmac.new(derived, key + client + server + seed, hashlib.sha512).digest()
        self.assertEqual(len(reference), 64)
        self.assertEqual(reference.hex(), KNOWN)
        self.assertEqual(reference[:24].hex(), KNOWN[:48])
        self.assertIn("0x98, 0xF9, 0xAA, 0x54", self.native)
        self.assertIn("SESSION_KEY_LENGTH == 40", self.native)


if __name__ == "__main__":
    unittest.main()
