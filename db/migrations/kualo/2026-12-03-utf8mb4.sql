-- Migration for KUALO: convert the API's tables from latin1 to utf8mb4.
-- Status and run instructions: docs/DEPLOY-TASKS.md
--
-- Why: MySQL's latin1 is Windows-1252, so plain-text columns (centre, region,
-- clientUseragent, appVersion, auditRoute) replace any character outside it
-- (e.g. Welsh w/y circumflex, non-Latin scripts, emoji) with "?". Encrypted
-- clinical data is hex, so it is unaffected either way.
--
-- What it does: CONVERT TO transcodes existing data losslessly. Text columns are
-- automatically widened to keep the same capacity in characters
-- (tinytext -> text, text -> mediumtext). There are no indexes on text columns,
-- so no index length limits apply. Characters already stored as "?" cannot be recovered.
--
-- Tested locally on MySQL 8.0.46 (same version as Kualo) against the dev and
-- decrypt tables on 03/12/2026. The *_v2 tables were not in the structure dump:
-- run the pre-check first and stop if any of them is missing or looks different.
--
-- Before running: phpMyAdmin -> Export -> Custom -> structure AND data, all tables.
-- Run at a quiet time: MyISAM tables are locked for writes while each ALTER runs
-- (seconds for tables of this size).

-- 1. PRE-CHECK (run on its own first and read the output)
SELECT table_name, engine, table_collation, table_rows
FROM information_schema.tables
WHERE table_schema = DATABASE()
ORDER BY table_name;

-- 2. MIGRATION
ALTER DATABASE CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;

ALTER TABLE `tbl_data_v2`             CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_data_dev`            CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_update_v2`           CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_update_dev`          CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_sodiumOsmo_v2`       CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_sodiumOsmo_dev`      CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_decrypt`             CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_decrypt_streamlined` CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;

-- 3. POST-CHECK: every row should show utf8mb4_0900_ai_ci
SELECT table_name, table_collation
FROM information_schema.tables
WHERE table_schema = DATABASE()
ORDER BY table_name;
