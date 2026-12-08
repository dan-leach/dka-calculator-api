const { getConnection } = require("./db");
const config = require("../config");

/**
 * Fetches the auditID and patientHash from the database.
 * @param {string} auditID - The audit ID to search for.
 * @returns {Promise<Object>} - The fetched data containing auditID and patientHash.
 */
async function checkAuditData(auditID) {
  let connection;
  try {
    connection = await getConnection("select");

    const sql = `SELECT * FROM ${
      process.env.NODE_ENV === "development"
        ? config.api.tables.updateDev
        : config.api.tables.update
    } WHERE auditID = ?`;

    const [rows] = await connection.execute(sql, [auditID]);

    if (rows.length === 0) {
      return false;
    }

    return rows[0];
  } catch (error) {
    console.error(error);
    throw new Error(`Audit data could not be updated: ${error.message}`);
  } finally {
    try {
      await connection.end();
    } catch {
      //no connection to close
    }
  }
}

module.exports = {
  checkAuditData,
};
