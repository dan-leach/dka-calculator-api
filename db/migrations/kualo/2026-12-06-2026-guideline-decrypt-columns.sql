-- Migration for KUALO: decrypt output tables for the 2026 guideline calculations.
-- Status and run instructions: docs/DEPLOY-TASKS.md
--
-- Why: from the 2026 guideline deploy, new episodes no longer store use2SD, store
-- weightLimitOverride as null (the weight-limit override was removed on 08/12/2026), and
-- retrospective episodes store insulinRate as null (no calculations are done).
-- /decrypt inserts null for these, which the current NOT NULL columns reject, so
-- the decrypt run would fail on the first new episode. Also adds columns so the
-- decrypt export shows the actual weight, the weight used for the calculations
-- (lower of actual and +3SD for age) and the guideline version.
--
-- Only the two decrypt output tables are changed. They are rebuilt from the
-- encrypted data on every /decrypt run, so no source data is touched.
--
-- Must be run BEFORE deploying the 2026 API. Independent of the utf8mb4
-- migration: either order works.
--
-- Tested locally on MySQL 8.0.46 (same version as Kualo) on 06/12/2026;
-- weightLimitOverride change tested locally on 08/12/2026.

-- 1. PRE-CHECK (run on its own first): weightLimitOverride, use2SD and insulinRate should show
--    IS_NULLABLE = NO, and weight / weightUsed / guidelineVersion should not be listed.
SELECT table_name, column_name, column_type, is_nullable
FROM information_schema.columns
WHERE table_schema = DATABASE()
  AND table_name IN ('tbl_decrypt', 'tbl_decrypt_streamlined')
  AND column_name IN ('weightLimitOverride', 'use2SD', 'insulinRate', 'weight', 'weightUsed', 'guidelineVersion')
ORDER BY table_name, column_name;

-- 2. MIGRATION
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

-- 3. POST-CHECK: re-run the pre-check. weightLimitOverride, use2SD and insulinRate should now show
--    IS_NULLABLE = YES, and the three new columns should be listed.
