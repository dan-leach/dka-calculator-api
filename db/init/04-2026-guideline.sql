-- LOCAL copy of migration db/migrations/kualo/2026-12-06-2026-guideline-decrypt-columns.sql
-- (pending on Kualo, see docs/DEPLOY-TASKS.md).
-- Runs after 03-utf8mb4.sql on a fresh local database.
--
-- Lets /decrypt store null for weightLimitOverride (stored as null since 08/12/2026),
-- use2SD (no longer sent) and insulinRate (null for
-- retrospective episodes), and adds weight, weightUsed and guidelineVersion to the
-- decrypt output tables.

ALTER TABLE `tbl_decrypt`
  MODIFY `weightLimitOverride` tinyint(1) DEFAULT NULL,
  MODIFY `use2SD` tinyint(1) DEFAULT NULL,
  MODIFY `insulinRate` decimal(4,2) DEFAULT NULL,
  ADD COLUMN `weight` float DEFAULT NULL AFTER `ketones`,
  ADD COLUMN `weightUsed` float DEFAULT NULL AFTER `weight`,
  ADD COLUMN `guidelineVersion` tinytext DEFAULT NULL AFTER `calculations`;

ALTER TABLE `tbl_decrypt_streamlined`
  MODIFY `insulinRate` decimal(4,2) DEFAULT NULL,
  ADD COLUMN `weight` float DEFAULT NULL AFTER `ketones`,
  ADD COLUMN `weightUsed` float DEFAULT NULL AFTER `weight`;
