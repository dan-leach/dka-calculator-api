# Deploy tasks (Kualo)

Manual steps on the hosted servers that go with code changes in this repo.
Add new tasks under **Pending**, in the order they must be done. When a task is
done, move it to **Done** with the date (dd/mm/yyyy) and who did it.

Kualo: MySQL 8.0.46, Node.js 26.13.1, Passenger (cPanel → *Setup Node.js App*),
database `dkacalcu_dka_database`.

## Pending

Do these in order with the next deploy of `development` to production.

1. **Back up the database.** phpMyAdmin → `dkacalcu_dka_database` → Export →
   Custom → structure **and** data, all tables.

2. **Convert tables to utf8mb4.** Run
   [`db/migrations/kualo/2026-12-03-utf8mb4.sql`](../db/migrations/kualo/2026-12-03-utf8mb4.sql)
   in phpMyAdmin (SQL tab). Run the pre-check query on its own first and stop if
   any `*_v2` table is missing. Independent of the code, so it can run before or
   after the deploy. Already applied locally.

3. **Deploy the API** (both `api` and `dev-api` apps), then **Run NPM Install** in
   *Setup Node.js App* for each. This adds `dotenv` and removes the unused `mysql`
   package. It also reinstalls `sqlite3` under Node 26 (Kualo was upgraded from
   Node 20). Restart the app.
   - Do **not** upload a `.env` file. The hosted apps keep using the variables set
     in cPanel.

4. **Deploy the client at the same time as the API.** They depend on each other's
   changes. For example, the new client omits an empty postcode on retrospective
   audit submission, and the old API returns a 500 for that.
   - The client now calls `https://api.dka-calculator.co.uk/` directly from every
     build, including any build uploaded to the hosted dev site. To build for
     dev-api instead, set `VITE_API_URL=https://dev-api.dka-calculator.co.uk/`
     for that build (see the client's `.env.example`).
   - The client no longer uses `/api-proxy`. Any `/api-proxy` rewrite or proxy
     rule on the Kualo sites (e.g. in `.htaccess`) is now unused and can be removed.

5. **Smoke test** (on `dev-api`/`dev.` first, then production):
   - `GET /config` loads, and `underDevelopment` is `true` on dev-api and `false` on api.
   - A test episode with a postcode completes on dev. This shows `sqlite3`/IMD
     works under Node 26.
   - A retrospective audit submission with "I don't have a postcode" ticked succeeds.
   - A pH 7.35 / no bicarbonate episode is rejected with a 400 message (not a 500)
     and sends no error email.

6. **Re-run `/decrypt`** to rebuild `tbl_decrypt` and `tbl_decrypt_streamlined`.
   Rows decrypted before 03/12/2026 have `insulinRate` = 0. Each run now empties
   both tables first.

### Behaviour changes in this deploy (for the changelog)

- `/calculate` rejects (400) episodes where neither pH (< 7.3) nor bicarbonate
  (< 15 mmol/L) meets the DKA threshold. This now also applies to **retrospective**
  episodes, which previously had no threshold check.
- `/calculate` no longer stores an episode that failed the weight check or calculations.
- `/update` accepts a missing postcode (IMD decile stored as null).
- `/decrypt` empties and rebuilds the decrypt tables on every run. The query flags
  `includeTests` and `forceLiveTables` now only mean true for `true` or `1`
  (previously `false` also counted as true).
- The dev-api (`NODE_ENV=development`) no longer sends error emails.
- Severity working text now states only the criteria that met the selected grade, e.g.
  `bicarbonate [4] is [<5mmol/L] ==> severe` for pH 7.25 / bicarbonate 4. Previously
  it always attributed the grade to pH, e.g. `pH [7.25] is [>=6 and <7.1] ==> severe`,
  and listed a bicarbonate that didn't meet the threshold as if it did (e.g. 20 shown
  as `<15mmol/L`). Both conditions are now joined with "and". A bicarbonate of 0
  is no longer omitted. Grading itself is unchanged for every input the API accepts.
  A `null` bicarbonate can no longer be graded severe, but the validator already
  rejects `null`.
- Client: API calls go straight to the API (no proxy); the target is set in
  `src/assets/fetchConfig.js` and can be overridden with `VITE_API_URL`.

## Done

| Date | Task | By |
|---|---|---|
| 03/12/2026 | `tbl_decrypt.insulinRate` and `tbl_decrypt_streamlined.insulinRate` → `decimal(4,2)` (was `tinyint(1)`, which stored 0.05/0.1 as 0) | Dan |
| 03/12/2026 | `tbl_sodiumOsmo_v2.calculations` and `tbl_sodiumOsmo_dev.calculations` → `text` (was `tinytext`, which truncated at 255 bytes) | Dan |
| 03/12/2026 | DELETE privilege granted to `dkacalcu_select`, needed by `/decrypt` emptying its output tables | Dan |
| 03/12/2026 | Node.js upgraded to 26.13.1 on Kualo | Dan |
