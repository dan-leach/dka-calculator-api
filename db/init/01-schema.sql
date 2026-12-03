-- Local development schema for dkacalcu_dka_database.
--
-- Source: structure-only phpMyAdmin export from Kualo (MySQL 8.0.46-cll-lve), 03/12/2026.
-- Column definitions, engines, charsets and keys are copied unchanged so local
-- behaviour (including silent truncation under the non-strict sql_mode) matches,
-- EXCEPT the fixes marked "FIX (dd/mm/yyyy)" below, which must also be applied
-- on Kualo (done 03/12/2026, see docs/DEPLOY-TASKS.md).
-- Only the tables the API uses in development are created: the *_dev tables
-- plus tbl_decrypt / tbl_decrypt_streamlined (which have no dev variants).
-- The live tables (tbl_data_v2, tbl_update_v2, tbl_sodiumOsmo_v2) are deliberately
-- absent, so ?forceLiveTables=true on /decrypt fails locally rather than reading anything.

SET time_zone = "+00:00";
SET NAMES utf8mb4;

CREATE TABLE `tbl_data_dev` (
  `id` int NOT NULL AUTO_INCREMENT,
  `episodeType` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `auditID` text CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `retrospectivePatientHash` datetime DEFAULT NULL,
  `retrospectiveEpisode` datetime DEFAULT NULL,
  `retrospectiveAuditData` datetime DEFAULT NULL,
  `appVersion` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `patientHash` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `legalAgreement` tinytext NOT NULL,
  `region` tinytext NOT NULL,
  `centre` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `clientDatetime` datetime NOT NULL,
  `serverDatetime` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `clientUseragent` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `clientIP` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `encryptedData` text NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=MyISAM DEFAULT CHARSET=latin1;

CREATE TABLE `tbl_update_dev` (
  `id` int NOT NULL AUTO_INCREMENT,
  `auditID` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `serverDatetime` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `clientUseragent` tinytext NOT NULL,
  `clientIP` tinytext NOT NULL,
  `appVersion` tinytext NOT NULL,
  `auditRoute` text,
  `encryptedData` text NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;

CREATE TABLE `tbl_sodiumOsmo_dev` (
  `id` int NOT NULL AUTO_INCREMENT,
  `serverDatetime` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `sodium` float NOT NULL,
  `glucose` float NOT NULL,
  -- FIX (03/12/2026): was tinytext (255 bytes); results are ~300 bytes and were truncated
  `calculations` text NOT NULL,
  `clientUseragent` tinytext NOT NULL,
  `clientIP` tinytext NOT NULL,
  `appVersion` tinytext NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;

CREATE TABLE `tbl_decrypt` (
  `id` int NOT NULL AUTO_INCREMENT,
  `episodeType` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `auditID` text CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `retrospectivePatientHash` datetime DEFAULT NULL,
  `retrospectiveEpisode` datetime DEFAULT NULL,
  `appVersion` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `patientNumber` int DEFAULT NULL,
  `legalAgreement` tinytext NOT NULL,
  `region` tinytext NOT NULL,
  `centre` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `clientDatetime` datetime NOT NULL,
  `serverDatetime` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `clientUseragent` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `clientIP` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `calculations` text CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `protocolStartDatetime` datetime NOT NULL,
  `patientAge` float NOT NULL,
  `patientSex` text NOT NULL,
  `pH` float NOT NULL,
  `bicarbonate` float DEFAULT NULL,
  `glucose` float DEFAULT NULL,
  `ketones` float DEFAULT NULL,
  `weightLimitOverride` tinyint(1) NOT NULL,
  `use2SD` tinyint(1) NOT NULL,
  `shockPresent` tinyint(1) NOT NULL,
  -- FIX (03/12/2026): was tinyint(1), which stored 0.05 and 0.1 as 0
  `insulinRate` decimal(4,2) NOT NULL,
  `preExistingDiabetes` tinyint(1) NOT NULL,
  `insulinDeliveryMethod` text,
  `ethnicGroup` text NOT NULL,
  `ethnicSubgroup` text NOT NULL,
  `preventableFactors` text NOT NULL,
  `imdDecile` int DEFAULT NULL,
  `auditTableID` int DEFAULT NULL,
  `auditImdDecile` int DEFAULT NULL,
  `auditEthnicGroup` text,
  `auditEthnicSubgroup` text,
  `auditProtocolEndDatetime` datetime DEFAULT NULL,
  `auditPreExistingDiabetes` tinyint(1) DEFAULT NULL,
  `auditPreventableFactors` text,
  `auditCerebralOedemaConcern` tinyint(1) DEFAULT NULL,
  `auditCerebralOedemaImaging` text,
  `auditCerebralOedemaTreatment` text,
  `auditClientUseragent` text CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `auditClientIP` text CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `auditAppVersion` text CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `auditServerDatetime` datetime DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=MyISAM DEFAULT CHARSET=latin1;

CREATE TABLE `tbl_decrypt_streamlined` (
  `count` int NOT NULL AUTO_INCREMENT,
  `dataGrade` text,
  `patientNumber` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `auditID` text CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `deduplicatedAuditIDs` text CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `protocolStartDatetime` datetime NOT NULL,
  `protocolEndDatetime` datetime DEFAULT NULL,
  `patientAge` float NOT NULL,
  `patientSex` text NOT NULL,
  `pH` float NOT NULL,
  `bicarbonate` float DEFAULT NULL,
  `glucose` float DEFAULT NULL,
  `ketones` float DEFAULT NULL,
  `shockPresent` tinyint(1) NOT NULL,
  -- FIX (03/12/2026): was tinyint(1), which stored 0.05 and 0.1 as 0
  `insulinRate` decimal(4,2) NOT NULL,
  `preExistingDiabetes` tinyint(1) NOT NULL,
  `insulinDeliveryMethod` text,
  `ethnicGroup` text NOT NULL,
  `ethnicSubgroup` text NOT NULL,
  `preventableFactors` text NOT NULL,
  `imdDecile` int DEFAULT NULL,
  `cerebralOedemaConcern` tinyint(1) DEFAULT NULL,
  `cerebralOedemaImaging` text CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `cerebralOedemaTreatment` text CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `region` tinytext NOT NULL,
  `centre` tinytext CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  `calculations` text CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL,
  PRIMARY KEY (`count`)
) ENGINE=MyISAM DEFAULT CHARSET=latin1;
