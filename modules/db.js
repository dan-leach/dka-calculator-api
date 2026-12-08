/**
 * @module db
 * @summary Shared MySQL connection settings and helper.
 *
 * @description Every database connection is created here so that host, port,
 * database name and credentials come from one place. The defaults reproduce
 * exactly what the API used before this module existed (host "localhost",
 * database "dkacalcu_dka_database", MySQL's default port), so a deployment
 * whose environment does not set DB_HOST / DB_PORT / DB_NAME behaves as before.
 *
 * Two credential sets are kept, as before:
 *   "select" -> process.env.selectUser / process.env.selectKey
 *   "insert" -> process.env.insertUser / process.env.insertKey
 *
 * @requires mysql2/promise
 */
const mysql = require("mysql2/promise");

const DEFAULT_DB_HOST = "localhost";
const DEFAULT_DB_NAME = "dkacalcu_dka_database";
const LOCAL_DB_HOSTS = ["localhost", "127.0.0.1", "::1"];

/**
 * Returns the effective database host.
 * @returns {string}
 */
const getDbHost = () => process.env.DB_HOST || DEFAULT_DB_HOST;

/**
 * Whether the effective database host is on this machine.
 * @returns {boolean}
 */
const isLocalDbHost = () => LOCAL_DB_HOSTS.includes(getDbHost());

/**
 * Builds the connection options for the given role.
 * @param {"select"|"insert"} role - Which credential set to use.
 * @returns {object} mysql2 connection options.
 */
function connectionOptions(role) {
  if (role !== "select" && role !== "insert") {
    throw new Error(`Unknown database role [${role}]`);
  }
  const options = {
    host: getDbHost(),
    user: role === "select" ? process.env.selectUser : process.env.insertUser,
    password: role === "select" ? process.env.selectKey : process.env.insertKey,
    database: process.env.DB_NAME || DEFAULT_DB_NAME,
  };
  //only pass a port when one is configured, so mysql2 keeps its own default (3306) otherwise
  if (process.env.DB_PORT) options.port = Number(process.env.DB_PORT);
  return options;
}

/**
 * Opens a new database connection. The caller must close it with connection.end().
 * @param {"select"|"insert"} role - Which credential set to use.
 * @returns {Promise<import("mysql2/promise").Connection>}
 */
const getConnection = (role) => mysql.createConnection(connectionOptions(role));

module.exports = { getConnection, getDbHost, isLocalDbHost, LOCAL_DB_HOSTS };
