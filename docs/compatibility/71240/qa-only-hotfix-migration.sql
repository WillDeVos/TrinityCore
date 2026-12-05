-- FOR ISOLATED 12.1.7.71240 QA HOTFIX DATABASE ONLY.
-- Source-only migration; NOT registered for automatic application.
-- BACK UP the QA hotfix schema first. Never apply to DELL/live 70961 data.
-- These columns must exist before a 71240 test Worldserver prepares hotfix statements.
ALTER TABLE `global_curve` ADD COLUMN `Subtype` int NOT NULL DEFAULT '0' AFTER `Type`;
ALTER TABLE `name_gen` ADD COLUMN `NameType` tinyint unsigned NOT NULL DEFAULT '0' AFTER `Sex`;
ALTER TABLE `spell_duration` ADD COLUMN `DurationPerLevel` int NOT NULL DEFAULT '0' AFTER `Duration`;
ALTER TABLE `trait_currency_source` ADD COLUMN `SuperDistrictSetID` int NOT NULL DEFAULT '0' AFTER `TraitNodeEntryID`;
ALTER TABLE `trait_system` ADD COLUMN `SpecializationID` int NOT NULL DEFAULT '0' AFTER `VariationType`;
ALTER TABLE `area_table` ADD COLUMN `ExplorationLevel` tinyint NOT NULL DEFAULT '0' AFTER `UwZoneMusic`;
ALTER TABLE `currency_types` ADD COLUMN `MaxQtyCurveID` int NOT NULL DEFAULT '0' AFTER `AccountTransferPercentage`;
ALTER TABLE `map` ADD COLUMN `OceanLiquidTypeID` int NOT NULL DEFAULT '0' AFTER `WdtFileDataID`;
ALTER TABLE `trait_currency` ADD COLUMN `SourcedMax` int NOT NULL DEFAULT '0' AFTER `PlayerDataElementCharacterID`;
ALTER TABLE `character_loadout` ADD COLUMN `Field_1_60_1_69876_003` int NOT NULL DEFAULT '0' AFTER `ItemContext`;
ALTER TABLE `faction` ADD COLUMN `RenownThresholdCurveID` int NOT NULL DEFAULT '0' AFTER `RenownCurrencyID`;
ALTER TABLE `item` ADD COLUMN `ItemPetFoodID` int NOT NULL DEFAULT '0' AFTER `SheatheType`;
ALTER TABLE `item` CHANGE COLUMN `Unknown1200` `AmmunitionType` tinyint unsigned NOT NULL DEFAULT '0';
ALTER TABLE `item_sparse` ADD COLUMN `AmmunitionType` tinyint unsigned NOT NULL DEFAULT '0' AFTER `OverallQualityID`;
ALTER TABLE `skill_line_ability` ADD COLUMN `Field_5_5_4_67090_0141` int NOT NULL DEFAULT '0' AFTER `SkillupSkillLineID`, ADD COLUMN `Field_5_5_4_67090_0142` int NOT NULL DEFAULT '0' AFTER `Field_5_5_4_67090_0141`;
