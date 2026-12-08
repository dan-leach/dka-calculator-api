/**
 * Runs the Postman collection tests.json against the LOCAL API, without Postman.
 *
 *   npm test                                   starts the API in-process on a free port
 *   TEST_BASE_URL=http://localhost:3000 npm test   uses an API that is already running
 *
 * Needs the local database (npm run db:up). Every request is a synthetic
 * episodeType "test" episode, written to the dev tables.
 *
 * Supports the small part of the Postman sandbox that tests.json uses:
 * pm.test, pm.response.to.have.status, pm.response.json, pm.response.code,
 * pm.expect(x).to.eql / to.equal / to.be.closeTo, pm.collectionVariables.get/set,
 * and {{variable}} substitution in the URL and body.
 * Collection-level pre-request scripts are run; item-level ones are not supported.
 */
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const net = require("net");

const LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]"];

const freePort = () =>
  new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });

/** Minimal Postman `pm` object for one request/response. */
function makePm(variables, response, results) {
  const expect = (actual) => {
    const api = {
      eql: (want) => assert.deepStrictEqual(actual, want),
      equal: (want) => assert.strictEqual(actual, want),
      be: {
        closeTo: (want, delta) => {
          if (typeof actual !== "number" || Math.abs(actual - want) > delta)
            throw new assert.AssertionError({
              message: `expected ${actual} to be within ${delta} of ${want}`,
            });
        },
      },
    };
    return { to: api };
  };
  return {
    test: (name, fn) => {
      try {
        fn();
        results.push({ name, ok: true });
      } catch (error) {
        results.push({ name, ok: false, error: error.message.split("\n")[0] });
      }
    },
    expect,
    response: response && {
      code: response.status,
      json: () => JSON.parse(JSON.stringify(response.json)),
      to: {
        have: {
          status: (code) => assert.strictEqual(response.status, code),
        },
      },
    },
    collectionVariables: {
      get: (key) => variables[key],
      set: (key, value) => (variables[key] = value),
    },
    environment: {
      get: (key) => variables[key],
      set: (key, value) => (variables[key] = value),
    },
    variables: {
      get: (key) => variables[key],
      set: (key, value) => (variables[key] = value),
    },
  };
}

const substitute = (text, variables) =>
  text.replace(/\{\{(\w+)\}\}/g, (match, key) =>
    key in variables ? String(variables[key]) : match
  );

const runScript = (events, listen, pm) =>
  (events || [])
    .filter((e) => e.listen === listen)
    .forEach((e) => new Function("pm", e.script.exec.join("\n"))(pm));

async function main() {
  const collection = JSON.parse(
    fs.readFileSync(path.join(__dirname, "..", "tests.json"), "utf8")
  );
  const variables = Object.fromEntries(
    (collection.variable || []).map((v) => [v.key, v.value])
  );

  if (process.env.TEST_BASE_URL) {
    variables.baseUrl = process.env.TEST_BASE_URL.replace(/\/$/, "");
  } else {
    //start the API in-process (same safety rails as npm run dev: local database only)
    process.env.NODE_ENV = "development";
    process.env.PORT = String(await freePort());
    process.env.HOST = "127.0.0.1";
    require("../index.js");
    variables.baseUrl = `http://127.0.0.1:${process.env.PORT}`;
  }

  const { hostname } = new URL(variables.baseUrl);
  if (!LOCAL_HOSTS.includes(hostname)) {
    console.error(
      `Refusing to run: ${variables.baseUrl} is not a local API. The tests create episodes.`
    );
    process.exit(1);
  }

  //wait for the API to accept requests
  for (let i = 0; ; i++) {
    try {
      await fetch(variables.baseUrl + "/config");
      break;
    } catch (error) {
      if (i > 50) throw error;
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  let passedItems = 0;
  let failedItems = 0;
  for (const item of collection.item) {
    runScript(collection.event, "prerequest", makePm(variables, null, []));

    const url = substitute(item.request.url.raw || item.request.url, variables);
    const res = await fetch(url, {
      method: item.request.method,
      headers: { "Content-Type": "application/json" },
      body: item.request.body ? substitute(item.request.body.raw, variables) : undefined,
    });
    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = text;
    }

    const results = [];
    const pm = makePm(variables, { status: res.status, json }, results);
    try {
      runScript(item.event, "test", pm);
    } catch (error) {
      results.push({ name: "test script", ok: false, error: error.message });
    }

    const failed = results.filter((r) => !r.ok);
    if (failed.length || !results.length) {
      failedItems++;
      console.log(`FAIL ${res.status} ${item.name}`);
      failed.forEach((r) => console.log(`       ${r.name}: ${r.error}`));
      if (!results.length) console.log("       no tests ran");
    } else {
      passedItems++;
      console.log(`ok   ${res.status} ${item.name} (${results.length} checks)`);
    }
  }

  console.log(`\n${passedItems} passed, ${failedItems} failed`);
  process.exit(failedItems ? 1 : 0);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
