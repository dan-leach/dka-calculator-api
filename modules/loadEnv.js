/**
 * @module loadEnv
 * @summary Loads a local .env file (if present) and applies development safety checks.
 *
 * @description Must be required before anything that reads process.env.
 *
 * - If a .env file exists next to index.js it is loaded with dotenv. Variables
 *   already set in the real environment always win (dotenv never overrides).
 *   When no .env file exists (as on the hosted servers) dotenv is not even
 *   required, so behaviour there is unchanged.
 * - In development (NODE_ENV=development) the API refuses to start unless the
 *   database host is local, so a local session can never write to a remote database.
 * - Ensures ./private exists (used for the failed update attempts log).
 */
const fs = require("fs");
const path = require("path");

const envPath = path.join(__dirname, "..", ".env");
if (fs.existsSync(envPath)) {
  require("dotenv").config({ path: envPath, quiet: true });
}

const { getDbHost, isLocalDbHost, LOCAL_DB_HOSTS } = require("./db");

if (process.env.NODE_ENV === "development" && !isLocalDbHost()) {
  console.error(
    `Refusing to start: NODE_ENV=development but DB_HOST is [${getDbHost()}]. ` +
      `In development the database host must be one of: ${LOCAL_DB_HOSTS.join(", ")}.`
  );
  process.exit(1);
}

//same relative path as the appendFileSync in the /update route
fs.mkdirSync("./private", { recursive: true });
