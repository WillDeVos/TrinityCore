"""R196: the actual realm and socket use identical exact-build variant selection."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class RealmAuthAdmission(unittest.TestCase):
    def test_exact_lookup_shared_and_before_session_mutation(self):
        realm = (ROOT / "src/server/shared/Realm/RealmList.cpp").read_text()
        join = realm.split("RealmJoinResult RealmList::JoinRealm", 1)[1]
        admission = join.index("ClientBuild::FindAuthKey(ClientBuild::GetBuildInfo(build), buildVariant)")
        rejection = join.index("return { .Result = ERROR_BAD_VERSION };", admission)
        for marker in ("GetRandomBytes(serverSecret)", "LOGIN_UPD_BNET_GAME_ACCOUNT_LOGIN_INFO",
                       "LoginDatabase.DirectExecute(stmt)", "joinTicket.set_gameaccount", ".Result = ERROR_OK"):
            self.assertLess(rejection, join.index(marker))
        self.assertLess(join.index("ERROR_USER_SERVER_NOT_PERMITTED_ON_REALM"), admission)

    def test_worldsocket_exact_lookup_and_constant_time_verification_remain(self):
        src = (ROOT / "src/server/game/Server/WorldSocket.cpp").read_text()
        auth = src.split("void WorldSocket::HandleAuthSessionCallback", 1)[1].split(
            "void WorldSocket::LoadSessionPermissionsCallback", 1)[0]
        self.assertIn("ClientBuild::GetBuildInfo(account.Game.Build)", auth)
        self.assertIn("ClientBuild::FindAuthKey(buildInfo, buildVariant)", auth)
        self.assertLess(auth.index("if (!clientBuildAuthKey)"), auth.index("CalculateAuthSessionProof"))
        self.assertLess(auth.index("CRYPTO_memcmp"), auth.index("_authed = true"))

    def test_both_rpc_callers_publish_join_data_only_on_success(self):
        for path in ("src/server/bnetserver/Services/GameUtilitiesService.cpp",
                     "src/server/game/Services/WorldserverGameUtilitiesService.cpp"):
            src = (ROOT / path).read_text().split("RealmJoinResult result = sRealmList->JoinRealm", 1)[1]
            self.assertRegex(src, re.compile(r"if \(result.Result == ERROR_OK\)\s*\{\s*responseValues.emplace_back\(\"Param_RealmJoinTicket\""))
            self.assertIn("return result.Result;", src)
