/**
 * Builds db/fixtures/imd-synthetic.sqlite3: a tiny stand-in for modules/imd.sqlite3
 * (ONS postcode directory + IMD 2019) containing only MADE-UP postcodes and LSOAs.
 * "XX" is not a real UK postcode area, and E0199990x are not real LSOA codes.
 *
 *   XX1 1AA -> decile 3
 *   XX2 2BB -> decile 8
 *   XX3 3CC -> postcode known, but LSOA has no IMD row (lookup returns null)
 *   any other postcode -> not found (lookup returns null)
 *
 * Same table and column names as the queries in modules/getImdDecile.js.
 */
const fs = require("fs");
const path = require("path");
const sqlite3 = require("sqlite3");

const target = path.join(__dirname, "..", "db", "fixtures", "imd-synthetic.sqlite3");
fs.mkdirSync(path.dirname(target), { recursive: true });
if (fs.existsSync(target)) fs.unlinkSync(target);

const db = new sqlite3.Database(target);
db.serialize(() => {
  db.run(
    "CREATE TABLE imd19 (lsoa_code_11 TEXT PRIMARY KEY, lsoa_name_11 TEXT, imd_rank INTEGER, imd_decile INTEGER)"
  );
  db.run("CREATE TABLE onspd_aug19 (pcds TEXT PRIMARY KEY, lsoa11 TEXT)");

  const imd = db.prepare("INSERT INTO imd19 VALUES (?, ?, ?, ?)");
  imd.run("E01999901", "Synthetic LSOA 001A", 7000, 3);
  imd.run("E01999902", "Synthetic LSOA 002A", 26000, 8);
  imd.finalize();

  const pc = db.prepare("INSERT INTO onspd_aug19 VALUES (?, ?)");
  pc.run("XX1 1AA", "E01999901");
  pc.run("XX2 2BB", "E01999902");
  pc.run("XX3 3CC", "E01999903");
  pc.finalize();
});
db.close((err) => {
  if (err) throw err;
  console.log(`Wrote synthetic IMD fixture: ${path.relative(process.cwd(), target)}`);
});
