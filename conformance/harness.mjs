// The OpenID Foundation relying-party plans, with `createClavia` as the relying party (conformance/README.md).
//
//   node conformance/harness.mjs --baseline conformance/baseline.json --out conformance/.work/report [--write-baseline]
//
// conformance/run.sh starts the suite and runs this. For each module of each plan, the suite becomes an issuer
// at https://suite.clavia.test:<port>/test/a/<alias>/ and waits; the harness then makes a new Clavia for that
// issuer, as an application would, and goes through what the module expects: sign-in (the suite's authorization
// endpoint answers at once, with no page), the callback, and for the logout plan an RP-initiated sign-out, after
// which the suite posts a logout token to the relying party's back-channel URI, served here. A module that hands
// the relying party something it must refuse passes when the relying party stops there.
//
// Each module's outcome is compared with the baseline, in both directions, as clavia's conformance/compare.py
// does: any difference exits 1. Only the package's public API is used, from dist/ (npm run build).

import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createServer } from "node:https";
import { argv, env, exit } from "node:process";

import { Agent, buildConnector, fetch as undiciFetch } from "undici";

import { createClavia, memoryAttemptStore, memoryReplayCache, memorySessionStore } from "../dist/index.js";
import { differences as compare, nextBaseline } from "./compare.mjs";

const SUITE = (env.CLAVIA_CONFORMANCE_SUITE ?? "https://suite.clavia.test:18443").replace(/\/$/, "");
const RP_PORT = Number(env.CLAVIA_CONFORMANCE_RP_PORT ?? "18444");
// 127.0.0.1 is enough with Docker Desktop; on Linux the suite reaches this machine on the Docker bridge, so CI
// binds every address of its throwaway runner.
const RP_BIND = env.CLAVIA_CONFORMANCE_RP_BIND ?? "127.0.0.1";
const RP = `https://rp.clavia.test:${RP_PORT}`;
const ALIAS = "clavia-js-core";
const CLIENT_ID = "clavia-js-core-rp";
const CLIENT_SECRET = randomBytes(24).toString("base64url");
const certificate = readFileSync(env.CLAVIA_CONFORMANCE_CA ?? "conformance/.work/certs/clavia.test.pem", "utf8");
const key = readFileSync(env.CLAVIA_CONFORMANCE_KEY ?? "conformance/.work/certs/clavia.test-key.pem", "utf8");

const option = (name) => {
  const at = argv.indexOf(name);

  return at === -1 ? undefined : argv[at + 1];
};
const baselinePath = option("--baseline") ?? "conformance/baseline.json";
const out = option("--out") ?? "conformance/.work/report";
const writeBaseline = argv.includes("--write-baseline");
// Runs some plans alone, by a part of their name (to iterate on the harness): the baseline is not compared then.
const only = option("--only");

/** The plans the core is certified against, with the variants each needs. */
const STATIC = { client_registration: "static_client", request_type: "plain_http_request" };
const PLANS = [
  { name: "oidcc-client-basic-certification-test-plan", variant: STATIC, logout: false },
  {
    name: "oidcc-client-config-certification-test-plan",
    variant: { ...STATIC, client_auth_type: "client_secret_basic", response_mode: "default" },
    logout: false,
  },
  {
    name: "oidcc-client-back-channel-logout-rp-basic",
    variant: { ...STATIC, client_auth_type: "client_secret_basic", response_mode: "default" },
    logout: true,
  },
];

const configuration = {
  alias: ALIAS,
  description: "@clavia-auth/core, the relying party (clavia-js-core conformance/)",
  // How long a module waits for a call the relying party must not make, before deciding it refused: enough for a
  // relying party that stops at once.
  waitTimeoutSeconds: 5,
  client: {
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    redirect_uri: `${RP}/auth/callback`,
    post_logout_redirect_uri: `${RP}/`,
    backchannel_logout_uri: `${RP}/auth/backchannel-logout`,
  },
};

// The suite's name, and the relying party's, called on 127.0.0.1, trusting this run's certificate alone.
const connect = buildConnector({ ca: certificate });
const dispatcher = new Agent({
  connect: (options, callback) =>
    connect({ ...options, hostname: "127.0.0.1", servername: options.hostname }, callback),
});
const suiteFetch = async (input, init) => {
  const request = new Request(input, init);
  const body = request.body === null ? null : await request.arrayBuffer();
  const response = await undiciFetch(request.url, {
    method: request.method,
    headers: [...request.headers],
    body,
    redirect: request.redirect,
    signal: request.signal,
    dispatcher,
  });

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: [...response.headers],
  });
};

async function api(method, path, body, accept = "application/json") {
  const response = await suiteFetch(`${SUITE}/${path}`, {
    method,
    headers: { Accept: accept, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error(`${method} ${path}: ${String(response.status)} ${(await response.text()).slice(0, 300)}`);
  }

  return response.headers.get("Content-Type")?.includes("json") ? response.json() : response.arrayBuffer();
}

const variantName = (value) =>
  value === undefined || value === null
    ? ""
    : Object.keys(value)
        .sort()
        .map((key) => `[${key}=${String(value[key])}]`)
        .join("");

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** What the suite logged as a failure for a module: the messages a pinned failure's reason is checked against. */
async function failuresOf(id) {
  try {
    const entries = await api("GET", `api/log/${id}`);

    return (Array.isArray(entries) ? entries : [])
      .filter((entry) => entry?.result === "FAILURE")
      .map((entry) => String(entry.msg ?? entry.error ?? "a failure with no message"));
  } catch (error) {
    log(`  the module's log could not be read: ${String(error)}`);

    return [];
  }
}

async function waitFor(id, states, seconds) {
  const until = Date.now() + seconds * 1000;
  for (;;) {
    const info = await api("GET", `api/info/${id}`);
    if (states.includes(info.status) || info.status === "INTERRUPTED") {
      return info;
    }
    if (Date.now() > until) {
      return info;
    }
    await pause(500);
  }
}

// The relying party of the module running now, which the back-channel URI below answers for.
let current = null;
let lastRefusal = null;

const server = createServer({ cert: certificate, key }, (incoming, outgoing) => {
  const chunks = [];
  incoming.on("data", (chunk) => chunks.push(chunk));
  incoming.on("end", () => {
    void (async () => {
      const request = new Request(`${RP}${incoming.url ?? "/"}`, {
        method: incoming.method,
        headers: Object.entries(incoming.headers).flatMap(([name, value]) =>
          Array.isArray(value) ? value.map((v) => [name, v]) : value === undefined ? [] : [[name, value]],
        ),
        body: incoming.method === "GET" || incoming.method === "HEAD" ? undefined : Buffer.concat(chunks),
      });
      const response =
        current === null ? new Response("No relying party now.", { status: 503 }) : await current.handle(request);
      log(`  ← the suite called ${incoming.method ?? "?"} ${incoming.url ?? "/"}: ${String(response.status)}`);
      outgoing.writeHead(response.status, Object.fromEntries(response.headers));
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    })().catch((error) => {
      outgoing.writeHead(500);
      outgoing.end(String(error));
    });
  });
});

const lines = [];
function log(line) {
  lines.push(line);
  console.log(line);
}

/** The relying party, as an application makes it, for the issuer the module is. */
function relyingParty() {
  const stores = { production: false };

  return createClavia({
    issuer: `${SUITE}/test/a/${ALIAS}/`,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    appUrl: RP,
    sessionKey: randomBytes(32).toString("base64url"),
    sessions: memorySessionStore(stores),
    attempts: memoryAttemptStore(stores),
    replayCache: memoryReplayCache(stores),
    fetch: suiteFetch,
    signInFailed: (error) => {
      lastRefusal = `${error.reason}: ${error.message}`;

      return new Response("Sign-in failed.", { status: 400 });
    },
  });
}

const cookieOf = (response, name) =>
  response.headers
    .getSetCookie()
    .map((cookie) => cookie.split(";")[0] ?? "")
    .find((pair) => pair.startsWith(`${name}=`) && pair.length > name.length + 1);

/** Follows the suite's redirects until the browser would come back to the relying party. */
async function toRelyingParty(location) {
  let next = location;
  for (let hop = 0; hop < 5 && next !== null && !next.startsWith(RP); hop += 1) {
    const response = await suiteFetch(next, { redirect: "manual" });
    next = response.headers.get("Location");
    if (next !== null) {
      next = new URL(next, SUITE).href;
    }
  }

  return next;
}

/** One sign-in, as a browser goes through it: the session cookie when it succeeded. */
async function signIn(clavia, finished) {
  lastRefusal = null;
  const started = await clavia.handle(new Request(`${RP}/auth/sign-in`));
  const attempt = cookieOf(started, "__Host-clavia_tx");
  const location = started.headers.get("Location");
  if (started.status !== 303 || location === null) {
    log(`  the relying party did not start the sign-in: ${String(started.status)} ${lastRefusal ?? ""}`);
    return undefined;
  }
  // A discovery module ends once the relying party has read the issuer's configuration: going on to the
  // authorization endpoint after that would be a call the module counts against it.
  if (await finished()) {
    log("  the module ended once the relying party read discovery");
    return undefined;
  }
  const callback = await toRelyingParty(location);
  if (callback === null || !callback.startsWith(`${RP}/auth/callback`)) {
    log(`  the suite did not send the browser back: ${String(callback)}`);
    return undefined;
  }
  const done = await clavia.handle(
    new Request(callback, { headers: attempt === undefined ? {} : { Cookie: attempt } }),
  );
  const session = cookieOf(done, "__Host-clavia_session");
  if (session === undefined) {
    log(`  the relying party refused the sign-in (${String(done.status)}): ${lastRefusal ?? "no reason given"}`);
    return undefined;
  }
  const signedIn = await clavia.session(new Request(`${RP}/`, { headers: { Cookie: session } }));
  log(`  signed in as ${signedIn?.person.sub ?? "nobody"}`);

  return session;
}

/** The core fetches the issuer's keys again on an unknown `kid`, at most once a minute. */
const KEYS_REFETCH_WAIT_MS = 61_000;

/** How long the discovery module may take to be marked finished once the relying party has read discovery. */
const DISCOVERY_SETTLE_MS = 2_000;

/** Whether the module is finished, asked every tenth of a second until it is or `ms` have passed. */
async function finishedWithin(finished, ms) {
  const until = Date.now() + ms;
  for (;;) {
    if (await finished()) {
      return true;
    }
    if (Date.now() > until) {
      return false;
    }
    await pause(100);
  }
}

/**
 * What the module expects of a relying party: a sign-in; for a key rotation, a second sign-in once the issuer has
 * rotated its key; for the logout plan, an RP-initiated sign-out, after which the suite posts its logout token.
 */
async function drive(module, logout, finished) {
  const clavia = relyingParty();
  current = clavia;

  // The discovery module ends on the relying party's read of the configuration, and the suite marks it finished a
  // moment after answering it: asked once at once, it may still say running, and the authorization request that
  // follows is then logged against a finished module (#64). Ask until it says so, for a while.
  const ended = /discovery-openid-config/.test(module) ? () => finishedWithin(finished, DISCOVERY_SETTLE_MS) : finished;
  const session = await signIn(clavia, ended);
  if (session === undefined) {
    return;
  }
  if (/signing-key-rotation/.test(module) && !(await finished())) {
    log("  signing in again after the issuer's key rotation, past the core's minute between key fetches");
    await pause(KEYS_REFETCH_WAIT_MS);
    await signIn(clavia, finished);
  }

  if (logout) {
    const signedOut = await clavia.handle(
      new Request(`${RP}/auth/sign-out`, { method: "POST", headers: { Cookie: session, Origin: RP } }),
    );
    const endSession = signedOut.headers.get("Location");
    log(
      `  signed out (${String(signedOut.status)}), sent to ${endSession === null ? "nowhere" : new URL(endSession).pathname}`,
    );
    if (endSession !== null && !endSession.startsWith(RP)) {
      await toRelyingParty(endSession);
    }
  }
}

async function main() {
  await new Promise((resolve) => server.listen(RP_PORT, RP_BIND, resolve));
  mkdirSync(out, { recursive: true });
  const results = {};
  const failures = {};

  for (const plan of PLANS.filter((entry) => only === undefined || entry.name.includes(only))) {
    const created = await api(
      "POST",
      `api/plan?${new URLSearchParams({ planName: plan.name, variant: JSON.stringify(plan.variant) })}`,
      configuration,
    );
    const planName = plan.name + variantName(plan.variant);
    log(`Plan ${planName}: ${created.id}`);

    for (const module of created.modules) {
      const name = `${planName} / ${module.testModule}${variantName(module.variant)}`;
      log(`${module.testModule}${variantName(module.variant)}`);
      const runner = await api(
        "POST",
        `api/runner?${new URLSearchParams({
          test: module.testModule,
          plan: created.id,
          ...(module.variant ? { variant: JSON.stringify(module.variant) } : {}),
        })}`,
      );
      let info = await waitFor(runner.id, ["WAITING", "FINISHED"], 60);
      if (info.status === "WAITING") {
        const finished = async () => (await api("GET", `api/info/${runner.id}`)).status === "FINISHED";
        try {
          await drive(module.testModule, plan.logout, finished);
        } catch (error) {
          log(`  the harness failed: ${String(error)}`);
        }
        info = await waitFor(runner.id, ["FINISHED"], 60);
      }
      current = null;
      results[name] = String(info.result ?? info.status ?? "UNKNOWN");
      log(`  → ${results[name]}`);
      if (results[name] === "FAILED") {
        failures[name] = await failuresOf(runner.id);
        for (const failure of failures[name]) {
          log(`    ${failure}`);
        }
      }
    }

    try {
      const exported = await api("GET", `api/plan/exporthtml/${created.id}`, undefined, "application/zip");
      writeFileSync(`${out}/${plan.name}-${created.id}.zip`, Buffer.from(exported));
    } catch (error) {
      log(`The plan's export failed: ${String(error)}`);
    }
  }
  server.close();

  const sorted = Object.fromEntries(Object.entries(results).sort(([a], [b]) => a.localeCompare(b)));
  writeFileSync(`${out}/results.json`, `${JSON.stringify(sorted, null, 2)}\n`);
  writeFileSync(`${out}/failures.json`, `${JSON.stringify(failures, null, 2)}\n`);
  writeFileSync(`${out}/run.log`, `${lines.join("\n")}\n`);
  if (only !== undefined) {
    console.log(`Only the plans matching "${only}" ran: the baseline is not compared.`);
    return 0;
  }

  let baseline = {};
  try {
    baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
  } catch {
    // No baseline yet: every module is new.
  }
  if (writeBaseline) {
    // A failure pinned to its reason stays pinned while the module still fails for it.
    writeFileSync(baselinePath, `${JSON.stringify(nextBaseline(baseline, sorted, failures), null, 2)}\n`);
    console.log(`Recorded as ${baselinePath}.`);
    return 0;
  }

  const differences = compare(baseline, sorted, failures).map(
    ({ name, expected, actual, why }) => `| \`${name}\` | ${expected} | ${actual} | ${why} |`,
  );
  const count = Object.keys(sorted).length;
  const report =
    differences.length === 0
      ? `Every one of the ${String(count)} modules has its baseline outcome.\n`
      : [
          `${String(differences.length)} of ${String(count)} modules differ from \`conformance/baseline.json\`:`,
          "",
          "| Module | Baseline | This run | |",
          "|---|---|---|---|",
          ...differences,
          "",
          "A regression is a bug or a change to explain. A module that now does better means the baseline is",
          "stale: update it (`--write-baseline`, or by hand) in the change that improved it. An accepted failure",
          "that now fails for another reason is a new failure, hidden behind the accepted one until now.",
          "",
        ].join("\n");
  writeFileSync(`${out}/report.md`, report);
  console.log(report);

  return differences.length === 0 ? 0 : 1;
}

main().then(exit, (error) => {
  console.error(error);
  server.close();
  exit(2);
});
