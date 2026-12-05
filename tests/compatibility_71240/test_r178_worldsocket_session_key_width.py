"""R178: exact native WorldSocket session-key width + independent synthetic proof."""
from pathlib import Path
import hashlib
import hmac
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
KNOWN_ANSWER = (
    "66f1e53efda4ce71ea639ae479845e2847293d35b8ff31599e55e56088b7a260"
    "53cb8ecb9d21e00abcb4f6455a878ec704e2e787af203e8b593f44a4b3776ad4"
)


class NativeWorldSocketContract(unittest.TestCase):
    def test_exact_real_worldsocket_widths_and_constant_time(self):
        world = (ROOT / "src/server/game/Server/WorldSocket.cpp").read_text(encoding="utf-8")
        packet = (ROOT / "src/server/game/Server/Packets/AuthenticationPackets.h").read_text(encoding="utf-8")
        header = (ROOT / "src/server/game/Server/WorldSocketAuth.h").read_text(encoding="utf-8")
        native = (ROOT / "tests/game/WorldSocketAuth.cpp").read_text(encoding="utf-8")
        self.assertRegex(world, r"std::array<uint8,\s*64>\s+KeyData")
        self.assertIn("GetBinary<64>()", world)
        self.assertIn("static constexpr uint32 DigestLength = 24;", packet)
        self.assertRegex(header, r"std::array<uint8,\s*64>\s+const&\s+accountSessionKey")
        self.assertRegex(header, r"std::array<uint8,\s*16>\s+const&\s+buildAuthKey")
        self.assertRegex(native, r"std::array<uint8,\s*64>\s+AccountKey")
        self.assertIn("WorldSocketAuth::CalculateAuthSessionProof", world)
        self.assertIn("CRYPTO_memcmp(", world)
        # R196 centralizes exact variant lookup; retain the rejection contract.
        auth = world.split("void WorldSocket::HandleAuthSessionCallback", 1)[1].split(
            "void WorldSocket::LoadSessionPermissionsCallback", 1)[0]
        lookup = auth.index("ClientBuild::FindAuthKey(buildInfo, buildVariant)")
        rejection = auth.index("if (!clientBuildAuthKey)", lookup)
        proof = auth.index("WorldSocketAuth::CalculateAuthSessionProof", rejection)
        self.assertIn("SendAuthResponseError(ERROR_BAD_VERSION)", auth[rejection:proof])
        self.assertIn("return;", auth[rejection:proof])
        self.assertLess(proof, auth.index("CRYPTO_memcmp(", proof))

    def test_independent_hmac_matches_native_synthetic_64byte_vector(self):
        account = bytes(range(64))  # synthetic, NOT a player account/session key
        build = bytes(range(0xA0, 0xB0))  # synthetic, NOT a 71240 build auth key
        local = bytes(range(32))
        server = bytes(range(32, 64))
        check_seed = bytes(range(64, 96))
        reference = hmac.new(
            hashlib.sha512(account + build).digest(),
            local + server + check_seed,
            hashlib.sha512,
        ).digest()
        self.assertEqual(len(account), 64)
        self.assertEqual(len(build), 16)
        self.assertEqual(len(reference), 64)
        self.assertEqual(reference.hex(), KNOWN_ANSWER)
        self.assertEqual(reference[:24].hex(), KNOWN_ANSWER[:48])

    def test_no_fabricated_71240_auth_key_in_sql(self):
        sql = (ROOT / "sql/base/auth_database.sql").read_text(encoding="utf-8")
        marker = "INSERT INTO " + chr(96) + "build_auth_key" + chr(96) + " VALUES"
        keys = sql.split(marker, 1)[1].split("UNLOCK TABLES", 1)[0]
        self.assertEqual(len(re.findall(r"^\(71240,", keys, re.M)), 0)


if __name__ == "__main__":
    unittest.main()
