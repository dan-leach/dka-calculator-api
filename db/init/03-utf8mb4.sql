-- LOCAL copy of migration db/migrations/kualo/2026-12-03-utf8mb4.sql
-- (pending on Kualo, see docs/DEPLOY-TASKS.md), limited to the tables that exist locally.
-- Runs after 01-schema.sql on a fresh local database.
--
-- Converts the latin1 (MySQL's latin1 = Windows-1252) tables to utf8mb4, so text
-- outside Windows-1252 (e.g. Welsh w/y circumflex, non-Latin scripts, emoji) is
-- stored instead of being replaced with "?". CONVERT TO transcodes existing data.

ALTER DATABASE CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;

ALTER TABLE `tbl_data_dev`            CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_update_dev`          CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_sodiumOsmo_dev`      CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_decrypt`             CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE `tbl_decrypt_streamlined` CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
