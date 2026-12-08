/**
 * Creates a local development .env from .env.example, filling every <generated>
 * placeholder with a fresh random THROWAWAY value (RSA key pair, salt, DB passwords).
 *
 * Usage:
 *   node scripts/setup-env.js          create .env if it does not exist
 *   node scripts/setup-env.js --force  regenerate an existing (throwaway) .env;
 *                                      then run `npm run db:reset` because the
 *                                      DB passwords and encryption keys change
 *
 * It refuses to touch an existing .env that is not marked THROWAWAY_KEYS=true,
 * so it can never overwrite a file holding anything else.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const root = path.join(__dirname, "..");
const examplePath = path.join(root, ".env.example");
const envPath = path.join(root, ".env");
const force = process.argv.includes("--force");

if (fs.existsSync(envPath)) {
  const existing = fs.readFileSync(envPath, "utf8");
  if (!/^THROWAWAY_KEYS=true\s*$/m.test(existing)) {
    console.error(
      ".env exists but is not marked THROWAWAY_KEYS=true; refusing to modify it."
    );
    process.exit(1);
  }
  if (!force) {
    console.log(".env already exists (throwaway). Use --force to regenerate.");
    process.exit(0);
  }
}

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});
const b64 = (pem) => Buffer.from(pem, "utf8").toString("base64");
const secret = () => crypto.randomBytes(24).toString("hex");
const today = new Date();
const ddmmyyyy = [
  String(today.getDate()).padStart(2, "0"),
  String(today.getMonth() + 1).padStart(2, "0"),
  today.getFullYear(),
].join("/");

const generated = {
  lastUpdated: ddmmyyyy,
  DB_ROOT_PASSWORD: secret(),
  selectKey: secret(),
  insertKey: secret(),
  salt: crypto.randomBytes(32).toString("hex"),
  rsaPublicKey: b64(publicKey),
  rsaPrivateKey: b64(privateKey),
};

const output = fs
  .readFileSync(examplePath, "utf8")
  .replace(/^([A-Za-z_]+)=<generated>$/gm, (line, key) => {
    if (!(key in generated)) throw new Error(`No generator for ${key}`);
    return `${key}=${generated[key]}`;
  });

fs.writeFileSync(envPath, output);
console.log(
  `Wrote ${force ? "regenerated" : "new"} .env with throwaway keys, salt and DB passwords.`
);
if (force) console.log("Now run `npm run db:reset` so the database users match.");
