"""Verify the genuine 12.1.7.71240 SQL build identity remains auth-key fail-closed.

This does not validate client authentication and does not change installed databases.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]

class BuildIdentity71240(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = (ROOT / "sql/base/auth_database.sql").read_text(encoding="utf-8")
        cls.socket = (ROOT / "src/server/game/Server/WorldSocket.cpp").read_text(encoding="utf-8")

    def test_exact_identity_and_no_fabricated_build_auth_key(self):
        build_info = self.sql.split("INSERT INTO `build_info` VALUES", 1)[1].split("UNLOCK TABLES", 1)[0]
        build_keys = self.sql.split("INSERT INTO `build_auth_key` VALUES", 1)[1].split("UNLOCK TABLES", 1)[0]
        self.assertEqual(len(re.findall(r"^\(71240,12,1,7,NULL\)", build_info, re.M)), 1)
        self.assertEqual(len(re.findall(r"^\(71240,", build_keys, re.M)), 0,
                         "Never manufacture a 71240 key or copy the 70961 key")
        self.assertIn("ClientBuild::GetBuildInfo(account.Game.Build)", self.socket)
        self.assertIn("ClientBuild::FindAuthKey(buildInfo, buildVariant)", self.socket)
        metadata = (ROOT / "src/server/shared/Realm/ClientBuildInfo.h").read_text(encoding="utf-8")
        self.assertIn("std::ranges::find(buildInfo->AuthKeys, variant, &AuthKey::Variant)", metadata)
        self.assertIn("SendAuthResponseError(ERROR_BAD_VERSION)", self.socket)

if __name__ == "__main__":
    unittest.main()
