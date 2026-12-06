/**
 * Seeds the LOCAL development database with a few SYNTHETIC episodes.
 *
 * Everything goes through the real API code path (validation -> calculations ->
 * IMD lookup -> encryption with the throwaway RSA key -> insert): the API is
 * started in-process on a free port and called over HTTP, then shut down.
 *
 * Safety: refuses to run unless NODE_ENV=development, the .env keys are marked
 * THROWAWAY_KEYS=true and the database host is local (the last is also enforced
 * by modules/loadEnv.js).
 *
 * All data is invented: centres/regions are "Synthetic ...", postcodes use the
 * non-existent "XX" area from the IMD fixture, patient hashes are SHA-256 of
 * made-up strings. Running it again adds more rows; `npm run db:reset` clears them.
 */
const net = require("net");
const crypto = require("crypto");

require("../modules/loadEnv");
const { isLocalDbHost, getDbHost } = require("../modules/db");

function refuse(reason) {
  console.error(`db:seed refused: ${reason}`);
  process.exit(1);
}
if (process.env.NODE_ENV !== "development") refuse("NODE_ENV must be development");
if (process.env.THROWAWAY_KEYS !== "true") refuse(".env is not marked THROWAWAY_KEYS=true (run npm run setup)");
if (!isLocalDbHost()) refuse(`DB_HOST [${getDbHost()}] is not local`);

const syntheticHash = (label) =>
  crypto.createHash("sha256").update(`synthetic-${label}`).digest("hex");

const freePort = () =>
  new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });

const appVersion = { client: "seed", icp: "local" };

/** A synthetic /calculate payload; overrides change individual fields. */
function episode(overrides) {
  const now = new Date().toISOString();
  return {
    legalAgreement: true,
    retrospectiveEpisode: false,
    patientSex: "male",
    protocolStartDatetime: now,
    pH: 7.15,
    weight: 40,
    shockPresent: false,
    preExistingDiabetes: false,
    insulinDeliveryMethod: "",
    episodeType: "test",
    region: "Synthetic region",
    centre: "Synthetic Centre A",
    ethnicGroup: "Synthetic group",
    ethnicSubgroup: "Synthetic subgroup",
    preventableFactors: ["No"],
    patientAge: 14,
    weightLimitOverride: false,
    appVersion,
    clientDatetime: now,
    clientUseragent: "dka-calculator-api seed script",
    ...overrides,
  };
}

async function main() {
  const port = await freePort();
  process.env.PORT = String(port);
  process.env.HOST = "127.0.0.1";
  require("../index.js");
  const base = `http://127.0.0.1:${port}/`;

  // wait for the server to accept requests
  for (let i = 0; ; i++) {
    try {
      await fetch(base + "config");
      break;
    } catch (e) {
      if (i > 50) throw e;
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  let failures = 0;
  const post = async (label, route, body) => {
    const res = await fetch(base + route, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const json = await res.json();
    const ok = res.ok;
    if (!ok) failures++;
    console.log(
      `${ok ? "ok  " : "FAIL"} ${res.status} ${route.padEnd(28)} ${label}` +
        (json.auditID ? `  auditID=${json.auditID}` : "") +
        (ok ? "" : `\n     ${JSON.stringify(json)}`)
    );
    return json;
  };

  const p1 = syntheticHash("patient-1");
  const p2 = syntheticHash("patient-2");
  const p3 = syntheticHash("patient-3");

  const e1 = await post("moderate, IMD decile 3, with hash", "calculate",
    episode({ patientHash: p1, patientPostcode: "XX11AA", bicarbonate: 11, glucose: 28, ketones: 5.2 }));

  await post("severe + shock, pump, IMD decile 8", "calculate",
    episode({ pH: 6.95, shockPresent: true, patientSex: "female", patientAge: 12.5, weight: 38,
      preExistingDiabetes: true, insulinDeliveryMethod: "pump",
      patientHash: p2, patientPostcode: "XX22BB", centre: "Synthetic Centre B" }));

  const e3 = await post("mild, no hash, no postcode", "calculate",
    episode({ pH: 7.25, patientAge: 16, weight: 55 }));

  await post("above +3SD for age (weight used 22.43kg)", "calculate",
    episode({ pH: 7.05, patientAge: 3.6, weight: 50 }));

  await post("retrospective episode", "calculate",
    episode({ retrospectiveEpisode: true, patientHash: p3, patientPostcode: "XX33CC" }));

  if (e1.auditID) {
    await post("retrospective audit data for episode 1", "update", {
      auditID: e1.auditID,
      patientHash: p1,
      patientPostcode: "XX11AA",
      ethnicGroup: "Synthetic group",
      ethnicSubgroup: "Synthetic subgroup",
      protocolEndDatetime: new Date().toISOString(),
      preExistingDiabetes: false,
      preventableFactors: ["No"],
      cerebralOedemaConcern: false,
      appVersion,
      clientUseragent: "dka-calculator-api seed script",
      auditRoute: "seed",
    });
    await post("status of episode 1", "checkRetrospectiveStatus", { auditID: e1.auditID, patientHash: p1 });
  }

  if (e3.auditID) {
    await post("add hash to episode 3", "addRetrospectivePatientHash", {
      auditID: e3.auditID,
      patientHash: syntheticHash("patient-4"),
      protocolStartDate: new Date().toISOString(),
      centre: "Synthetic Centre A",
    });
  }

  await post("sodium/osmolality", "sodium-osmo", {
    sodium: 135, glucose: 30, appVersion, clientUseragent: "dka-calculator-api seed script",
  });

  console.log(failures ? `\n${failures} request(s) failed.` : "\nSeed complete.");
  process.exit(failures ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
