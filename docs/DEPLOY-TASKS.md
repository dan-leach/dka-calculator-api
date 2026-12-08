# Deploy tasks (Kualo)

Manual steps on the hosted servers that go with code changes in this repo.
Add new tasks under **Pending**, in the order they must be done. When a task is
done, move it to **Done** with the date (dd/mm/yyyy) and who did it.

Kualo: MySQL 8.0.46, Node.js 26.13.1, Passenger (cPanel → *Setup Node.js App*),
database `dkacalcu_dka_database`.

## Every release: after squash-merging `development` into `main`

`development` → `main` pull requests are merged with **Squash and merge**. This
creates a new commit on `main` that `development` doesn't have, so the next pull
request would show conflicts. Straight after each squash merge, record it in
`development` without changing any files:

```sh
git checkout development
git pull
git fetch origin
git merge -s ours origin/main -m "Record squash merge from main"
git push origin development
```

Only do this when `main` has nothing that isn't already in `development` (true
when `main` only changes through these pull requests).

## Pending

Do these in order with the next deploy of `development` to production.

1. **Back up the database.** phpMyAdmin → `dkacalcu_dka_database` → Export →
   Custom → structure **and** data, all tables.

2. **Final clinical check of the +3SD weight tables (Dan).** Before deploying,
   check `weightLimits3SD` in `config.json` against the 2026 guideline's +3SD weight
   for age table (section 13.6), row by row for both sexes: 37 rows each, ages 0
   to 18 in half years, as `[age in years, kg]`. They were entered from the values
   you supplied with the 2026 change. The calculations use the row at or below the child's age,
   and ages 18 and over use the 18-year row. The client form shows the same table.
   On 06/12/2026 a script compared them with the tables in
   `docs/2026-12-03 Draft BSPED DKA Guideline 2026.docx`: all 74 values matched.
   Recheck against the final published guideline if it differs from that draft.

3. **Update the decrypt tables for the 2026 calculations: BEFORE deploying the API.**
   Run
   [`db/migrations/kualo/2026-12-06-2026-guideline-decrypt-columns.sql`](../db/migrations/kualo/2026-12-06-2026-guideline-decrypt-columns.sql)
   in phpMyAdmin (SQL tab). Run the pre-check query on its own first.
   - It lets `tbl_decrypt.weightLimitOverride`, `tbl_decrypt.use2SD`,
     `tbl_decrypt.insulinRate` and `tbl_decrypt_streamlined.insulinRate` be NULL.
     Without this, `/decrypt` fails on the first 2026 episode, because
     `weightLimitOverride` is now stored as null and `use2SD` is no longer sent, and on
     retrospective episodes, whose `insulinRate` is now null.
   - The `weightLimitOverride` line was added to the migration on 08/12/2026. If you
     ran the migration before then, run only this on Kualo:
     ``ALTER TABLE `tbl_decrypt` MODIFY `weightLimitOverride` tinyint(1) DEFAULT NULL;``
   - It adds `weight`, `weightUsed` and `guidelineVersion` to `tbl_decrypt`, and
     `weight` and `weightUsed` to `tbl_decrypt_streamlined`.
   - Only the two decrypt output tables change; the source data tables are untouched.
     Either order with the utf8mb4 migration works. Already applied locally.

4. **Convert tables to utf8mb4.** Run
   [`db/migrations/kualo/2026-12-03-utf8mb4.sql`](../db/migrations/kualo/2026-12-03-utf8mb4.sql)
   in phpMyAdmin (SQL tab). Run the pre-check query on its own first and stop if
   any `*_v2` table is missing. Independent of the code, so it can run before or
   after the deploy. Already applied locally.

5. **Deploy the API** (both `api` and `dev-api` apps), then **Run NPM Install** in
   *Setup Node.js App* for each. This adds `dotenv` and removes the unused `mysql`
   package. It also reinstalls `sqlite3` under Node 26 (Kualo was upgraded from
   Node 20). Restart the app.
   - Do **not** upload a `.env` file. The hosted apps keep using the variables set
     in cPanel.

6. **Deploy the client at the same time as the API.** They depend on each other's
   changes. For example, the new client omits an empty postcode on retrospective
   audit submission, and the old API returns a 500 for that. The 2026 calculations
   change the `/calculate` response shape: the old client cannot read the new
   response, and the new client refuses a response without `guidelineVersion: "2026"`.
   - The client now calls `https://api.dka-calculator.co.uk/` directly from every
     build, including any build uploaded to the hosted dev site. To build for
     dev-api instead, set `VITE_API_URL=https://dev-api.dka-calculator.co.uk/`
     for that build (see the client's `.env.example`).
   - The client no longer uses `/api-proxy`. Any `/api-proxy` rewrite or proxy
     rule on the Kualo sites (e.g. in `.htaccess`) is now unused and can be removed.

7. **Smoke test** (on `dev-api`/`dev.` first, then production):
   - `GET /config` loads, and `underDevelopment` is `true` on dev-api and `false` on api.
   - A test episode with a postcode completes on dev. This shows `sqlite3`/IMD
     works under Node 26.
   - A retrospective audit submission with "I don't have a postcode" ticked succeeds.
   - A pH 7.35 / no bicarbonate episode is rejected with a 400 message (not a 500)
     and sends no error email.
   - `GET /config` includes `weightLimits3SD`, `guidelineVersion: "2026"` and
     `validation.weight.max` 150.
   - A test episode for a boy aged 17.2, 140 kg, pH 6.9, not shocked, generates a care
     pathway with weight used 105.71 kg, initial fluids 1000 mL, starting fluid rate
     333.3 mL/hour and insulin 5.29 Units/hour.

8. **Re-run `/decrypt`** to rebuild `tbl_decrypt` and `tbl_decrypt_streamlined`.
   Rows decrypted before 03/12/2026 have `insulinRate` = 0. Each run now empties
   both tables first. Check the new `weight`, `weightUsed` and `guidelineVersion`
   columns. `weight` is filled for all episodes. `weightUsed` is null for episodes
   before the 2026 deploy. `guidelineVersion` is "2021" for earlier calculated
   episodes and null for retrospective episodes. `use2SD` is null for 2026 episodes,
   `weightLimitOverride` is null for episodes from this deploy, and `insulinRate` is null
   for 2026 retrospective episodes.

### Behaviour changes in this deploy (for the changelog)

- `/calculate` rejects (400) episodes where neither pH (< 7.3) nor bicarbonate
  (< 15 mmol/L) meets the DKA threshold. This now also applies to **retrospective**
  episodes, which previously had no threshold check.
- `/calculate` no longer stores an episode whose calculations failed.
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

#### Treating centre names

- All centres are now listed by site (hospital) name rather than trust or health
  board, and out-of-date names are updated (December 2026). For example, "South Devon
  Healthcare" is now "Torbay Hospital", "Grampian" is now "Royal Aberdeen Children's
  Hospital" and "Dr Gray's Hospital, Elgin", and "The Pennine Acute Hospitals" is now
  "Royal Oldham Hospital" and "North Manchester General Hospital". The two centres
  that shared a name are now "Queen Elizabeth Hospital, Gateshead" and "Queen
  Elizabeth Hospital, Woolwich".
  Birmingham City Hospital and Sandwell General Hospital are replaced by Midland
  Metropolitan University Hospital (opened October 2024). Full list: `centreAliases`
  in `config.json`.
- `centreAliases` (current name -> previous names) keeps older episodes linked:
  `/addRetrospectivePatientHash` accepts the current name for an episode stored under
  a previous one, and `/decrypt?centre=` with a current name also exports episodes
  stored under its previous names. Stored centre names are not changed.
- When renaming a centre in future, add its old name to `centreAliases`.

#### 2026 BSPED guideline calculations

The 2021 calculations are replaced, not kept alongside.

- **Weight used:** every weight-based value uses the lower of the actual weight and
  the +3SD weight for age and sex (`config.weightLimits3SD`, row at or below the age,
  18-year row for 18 and over). The old 75 kg weight cap and all other 2021 caps are removed.
- **Shock bolus:** 10 mL/kg, maximum 500 mL (was 750 mL). Not subtracted from the deficit.
- **Initial fluids (new):** 10 mL/kg, maximum 1000 mL. Subtracted from the deficit
  unless shocked (replaces "bolus subtracted from the deficit").
- **Deficit:** 5% / 5% / 10% (mild / moderate / severe), unchanged; no maximum (was
  3750 / 7500 mL), replaced over 48 hours.
- **Maintenance:** Holliday–Segar over 24 hours; no maximum (was 2600 mL/day).
- **Insulin:** fixed at 0.05 Units/kg/hour; no maximum (was 0.05 or 0.1 chosen by
  the clinician, capped at 3.75 / 7.5 Units/hour). `insulinRate` in the request is ignored.
- **Glucose bolus:** 3 mL/kg (was 2 mL/kg), no maximum (was 150 mL).
- **HHS bolus:** 20 mL/kg, no maximum (was 1500 mL).
- **New:** hypertonic saline 3 mL/kg; mannitol 0.5 to 1 g/kg (returned as `min` and `max` in grams).
- **New:** `cerebralOedemaFluidRate`, the restricted fluid rate after treatment for
  cerebral oedema: deficit less initial fluids over 72 hours plus 50% of the
  maintenance rate (`config.cerebralOedemaFluids`). It is calculated from the starting
  values and does not allow for fluid already given.
- **Weight must be a number:** a weight sent as text (e.g. `"50"`) is now rejected
  (400) instead of causing a 500. The 2 to 150 kg range is unchanged.
- **Weight check removed (08/12/2026):** weights more than 2SD below or above the mean
  for age are no longer rejected, and there is no override. The client advises the
  user to double check such a weight, using `weightLimits.{male,female}.{lower,upper}`
  from `GET /config`. The hard limits (2 to 150 kg) are unchanged.
  `weightLimitOverride` is no longer sent; if an older client sends it, it is ignored.
- **Request:** `insulinRate`, `use2SD` and `weightLimitOverride` are no longer required, and are ignored if sent.
- **Response:** new `calculations` shape with `guidelineVersion: "2026"`, `weight`,
  `shockBolusVolume`, `initialFluidsVolume`, `deficit.volumeLessInitialFluids`,
  `hypertonicSalineVolume` and `mannitolDose`. `bolusVolume` and
  `deficit.volumeLessBolus` are gone. Working text says "Weight used (kg)" and
  shows weights to 2 decimal places.
- **Audit data:** the encrypted record adds `weightUsed` and `guidelineVersion`,
  takes `insulinRate` (0.05) from the calculation, and no longer stores `use2SD`.
  Retrospective episodes store all three as null. `weightLimitOverride` is stored as
  null for every new episode, even if an older client sends it.
- **Decrypt export:** `tbl_decrypt.weightLimitOverride` is null for new episodes
  (earlier episodes keep their stored value). `tbl_decrypt` gains `weight`, `weightUsed` and `guidelineVersion`
  ("2021" for earlier calculated episodes); `tbl_decrypt_streamlined` gains `weight`
  and `weightUsed`.
- **Age:** the calculations use the unrounded age; the stored age is still rounded
  to 2 decimal places.
- **`GET /config`:** adds `weightLimits3SD`, `guidelineVersion`, `maxVolumes`,
  `insulin`, `mannitol` and `cerebralOedemaFluids`, and new `mlsPerKg` keys. Removed: `caps`,
  `indicatorCoordinates`, `weightLimits.max`,
  `validation.insulinRate` and the unused `validation.patientAgeMonths`.
  `weightLimits.{male,female}.upper` (+2SD) are kept, unchanged, for the client's
  weight advice.

## Done

| Date | Task | By |
|---|---|---|
| 03/12/2026 | `tbl_decrypt.insulinRate` and `tbl_decrypt_streamlined.insulinRate` → `decimal(4,2)` (was `tinyint(1)`, which stored 0.05/0.1 as 0) | Dan |
| 03/12/2026 | `tbl_sodiumOsmo_v2.calculations` and `tbl_sodiumOsmo_dev.calculations` → `text` (was `tinytext`, which truncated at 255 bytes) | Dan |
| 03/12/2026 | DELETE privilege granted to `dkacalcu_select`, needed by `/decrypt` emptying its output tables | Dan |
| 03/12/2026 | Node.js upgraded to 26.13.1 on Kualo | Dan |
