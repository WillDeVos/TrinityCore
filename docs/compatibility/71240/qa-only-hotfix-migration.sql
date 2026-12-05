-- FOR ISOLATED 12.1.7.71240 QA HOTFIX DATABASE ONLY.
-- Source-only migration; NOT registered for automatic application.
-- BACK UP the QA hotfix schema first. Never apply to DELL/live 70961 data.
-- These columns must exist before a 71240 test Worldserver prepares hotfix statements.
ALTER TABLE `global_curve` ADD COLUMN `Subtype` int NOT NULL DEFAULT '0' AFTER `Type`;
ALTER TABLE `name_gen` ADD COLUMN `NameType` tinyint unsigned NOT NULL DEFAULT '0' AFTER `Sex`;
ALTER TABLE `spell_duration` ADD COLUMN `DurationPerLevel` int NOT NULL DEFAULT '0' AFTER `Duration`;
ALTER TABLE `trait_currency_source` ADD COLUMN `SuperDistrictSetID` int NOT NULL DEFAULT '0' AFTER `TraitNodeEntryID`;
ALTER TABLE `trait_system` ADD COLUMN `SpecializationID` int NOT NULL DEFAULT '0' AFTER `VariationType`;
