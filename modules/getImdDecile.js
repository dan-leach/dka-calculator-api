const sqlite3 = require("sqlite3").verbose();
const path = require("path");

/**
 * Sanitizes and formats the postcode, then queries the database for IMD data.
 *
 * Failures reject with an Error (never a plain string), so callers and
 * handleError can report error.message.
 *
 * @param {string} unformattedPostcode - The patient postcode, with or without a space.
 * @returns {Promise<number|null>} - The IMD decile or null if not found.
 * @throws {Error} If the postcode is not a non-empty string, the IMD database cannot be opened, or the query fails.
 */
async function getImdDecile(unformattedPostcode) {
  if (typeof unformattedPostcode !== "string" || !unformattedPostcode.trim()) {
    throw new Error(
      `IMD lookup requires a postcode string, received [${typeof unformattedPostcode}]`
    );
  }

  const formatPostcode = (postcode) => {
    postcode = postcode.replace(/\s+/g, "").toUpperCase();
    return postcode.slice(0, -3) + " " + postcode.slice(-3);
  };

  const postcode = formatPostcode(unformattedPostcode);

  //IMD_DB_PATH (relative to the project root) lets local development use the
  //synthetic fixture; unset, the real modules/imd.sqlite3 is used as before
  const dbPath = process.env.IMD_DB_PATH
    ? path.resolve(__dirname, "..", process.env.IMD_DB_PATH)
    : path.join(__dirname, "./imd.sqlite3");

  // Prepare the query
  const query = `
      SELECT
        onspd.pcds,
        imd.lsoa_name_11,
        imd.imd_rank,
        imd.imd_decile
      FROM
        imd19 AS imd
      INNER JOIN
        onspd_aug19 AS onspd ON imd.lsoa_code_11 = onspd.lsoa11
      WHERE
        onspd.pcds = ?
      LIMIT 1
    `;

  return new Promise((resolve, reject) => {
    // Open the database connection; only query once it has opened successfully
    const db = new sqlite3.Database(dbPath, sqlite3.OPEN_READONLY, (openErr) => {
      if (openErr) {
        reject(
          new Error(`IMD database connection failed: ${openErr.message}`, {
            cause: openErr,
          })
        );
        return;
      }

      // Execute the query
      db.get(query, [postcode], (queryErr, row) => {
        db.close(() => {
          if (queryErr) {
            reject(
              new Error(`IMD query failed: ${queryErr.message}`, {
                cause: queryErr,
              })
            );
          } else {
            resolve(row ? parseInt(row.imd_decile, 10) : null);
          }
        });
      });
    });
  });
}

module.exports = { getImdDecile };
