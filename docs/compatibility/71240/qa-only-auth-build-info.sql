-- STRICTLY OFFLINE/ISOLATED 12.1.7.71240 DEVELOPMENT AUTH DATABASE ONLY.
-- NOT registered as automatic migration; NOT a deployment authorization.
-- Back up isolated QA database first. Do not apply to DELL.
-- Build identification only: this DOES NOT add a build authentication key or enable login.
INSERT INTO `build_info` (`build`,`majorVersion`,`minorVersion`,`bugfixVersion`,`hotfixVersion`)
VALUES (71240,12,1,7,NULL)
ON DUPLICATE KEY UPDATE `majorVersion`=VALUES(`majorVersion`), `minorVersion`=VALUES(`minorVersion`),
 `bugfixVersion`=VALUES(`bugfixVersion`), `hotfixVersion`=VALUES(`hotfixVersion`);
-- Expect 0 rows until ORIGINAL Win-x64 WoW 71240 16-byte key is independently validated.
SELECT COUNT(*) AS verified_auth_key_variants FROM `build_auth_key` WHERE `build`=71240;
