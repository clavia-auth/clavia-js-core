import { afterEach, describe, expect, it, vi } from "vitest";

import { isClaviaError } from "../../src/index.js";
import {
  CONTRACT_RELEASE,
  createManagementClient,
  MANAGEMENT_SCOPES,
  ManagementError,
  type MachineManagementClientOptions,
} from "../../src/management/index.js";
import {
  AUDIENCE,
  BASE_URL,
  bearerError,
  CLIENT_ID,
  CLIENT_SECRET,
  clock,
  FakeClavia,
  type FakeClaviaOptions,
  ISSUER,
  problem,
} from "../support/fake-clavia.js";

const USER = {
  id: "usr_1",
  email: "ada@example.com",
  email_verified: true,
  is_active: true,
  name: "Ada",
  created_at: "2026-11-28T12:00:00Z",
  updated_at: "2026-11-28T12:00:00Z",
};

function setUp(fake: FakeClaviaOptions = {}, options: Partial<MachineManagementClientOptions> = {}) {
  const clavia = new FakeClavia(fake);
  const time = clock();
  const client = createManagementClient({
    issuer: ISSUER,
    baseUrl: BASE_URL,
    audience: AUDIENCE,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    fetch: clavia.fetch,
    clock: time,
    ...options,
  });

  return { clavia, client, time };
}

async function refusal(promise: Promise<unknown>): Promise<ManagementError> {
  const error: unknown = await promise.then(
    () => {
      throw new Error("The call succeeded.");
    },
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(ManagementError);

  return error as ManagementError;
}

describe("createManagementClient", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it.each([
    ["an http issuer", { issuer: "http://auth.example.com" }, /issuer must be https/],
    ["an http base URL", { baseUrl: "http://management.example.com/api/v1" }, /baseUrl must be https/],
    ["an issuer that is no URL", { issuer: "auth.example.com" }, /issuer is not a URL/],
    ["credentials in a URL", { baseUrl: "https://user:pass@management.example.com/api/v1" }, /no credentials/],
    ["a base URL short of /api/v1", { baseUrl: "https://management.example.com" }, /ending with \/api\/v1/],
    ["a base URL with a query", { baseUrl: `${BASE_URL}?x=1` }, /ending with \/api\/v1/],
    ["no audience", { audience: "" }, /audience is required/],
    ["no client secret", { clientSecret: "" }, /clientSecret is required/],
  ])("refuses %s", (_, options, message) => {
    expect(() => setUp({}, options)).toThrow(message);
  });

  it("takes plain http to a loopback issuer, for development", () => {
    expect(() => setUp({}, { issuer: "http://localhost:8080", baseUrl: "http://127.0.0.1:8081/api/v1" })).not.toThrow();
  });

  it("refuses to run in a browser", () => {
    vi.stubGlobal("document", {});

    expect(() => setUp()).toThrow(/not in a browser/);
  });

  it("states the Clavia release it is generated from, and the contract's scopes", () => {
    expect(CONTRACT_RELEASE).toMatch(/^\d+\.\d+\.\d+$/);
    expect(MANAGEMENT_SCOPES["read:users"]).toBe("View end users");
  });

  it("names each operation by its operationId within its tag", () => {
    const { client } = setUp();

    expect(typeof client.users.create).toBe("function");
    expect(typeof client.users.listSessions).toBe("function");
    expect(typeof client.users.endSession).toBe("function");
    expect(typeof client.users.import).toBe("function");
    expect(typeof client.clients.rotateSecret).toBe("function");
    expect(typeof client.roles.listUsers).toBe("function");
    expect(typeof client.resourceServers.listAuthorizationModels).toBe("function");
    expect(typeof client.samlKeys.rotate).toBe("function");
    expect(typeof client.audit.listEvents).toBe("function");
  });
});

describe("a call", () => {
  it("creates a user with the client's own token, and returns what the API answered", async () => {
    const { clavia, client } = setUp();
    clavia.on("POST", "/api/v1/users", () => Response.json(USER, { status: 201 }));

    const user = await client.users.create({ email: "ada@example.com", name: "Ada" });

    expect(user).toEqual(USER);
    const [call] = clavia.requests("/api/v1/users");
    expect(call?.headers.get("Authorization")).toBe("Bearer token-1");
    expect(call?.headers.get("Content-Type")).toBe("application/json");
    expect(JSON.parse(call?.body ?? "")).toEqual({ email: "ada@example.com", name: "Ada" });
  });

  it("asks for the token by client credentials, for the audience given, as the client is registered", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users", () => Response.json({ items: [], total: 0, page: 1, per_page: 20 }));

    await client.users.list();

    const [token] = clavia.requests("/oauth2/token");
    const form = new URLSearchParams(token?.body);
    expect(token?.method).toBe("POST");
    expect(form.get("grant_type")).toBe("client_credentials");
    expect(form.get("audience")).toBe(AUDIENCE);
    expect(form.has("scope")).toBe(false);
    expect(form.has("client_secret")).toBe(false);
    // Each half form-urlencoded before it is joined (RFC 6749 §2.3.1).
    const basic = atob(token?.headers.get("Authorization")?.replace(/^Basic /, "") ?? "");
    expect(basic.split(":").map(decodeURIComponent)).toEqual([CLIENT_ID, CLIENT_SECRET]);
  });

  it("names the scopes asked for, and posts the secret when the client is registered so", async () => {
    const { clavia, client } = setUp(
      {},
      { scopes: ["read:users", "create:users"], clientAuthentication: "client_secret_post" },
    );
    clavia.on("GET", "/api/v1/users", () => Response.json({ items: [], total: 0, page: 1, per_page: 20 }));

    await client.users.list();

    const [token] = clavia.requests("/oauth2/token");
    const form = new URLSearchParams(token?.body);
    expect(form.get("scope")).toBe("read:users create:users");
    expect(form.get("client_id")).toBe(CLIENT_ID);
    expect(form.get("client_secret")).toBe(CLIENT_SECRET);
    expect(token?.headers.has("Authorization")).toBe(false);
  });

  it("puts path parameters in the path, encoded, and the query in the query", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr%2F1", () => Response.json(USER));
    clavia.on("GET", "/api/v1/users", () => Response.json({ items: [], total: 0, page: 2, per_page: 5 }));

    await client.users.get("usr/1");
    await client.users.list({ page: 2, per_page: 5, q: "ada lovelace" });

    expect(clavia.requests("/api/v1/users/usr%2F1")).toHaveLength(1);
    const [list] = clavia.requests("/api/v1/users");
    expect(Object.fromEntries(list?.url.searchParams ?? [])).toEqual({ page: "2", per_page: "5", q: "ada lovelace" });
  });

  it.each([
    ["..", (client: ReturnType<typeof setUp>["client"]) => client.users.endSession("usr_1", "..")],
    [".", (client: ReturnType<typeof setUp>["client"]) => client.roles.unassign("rol_1", ".")],
    ["empty", (client: ReturnType<typeof setUp>["client"]) => client.users.get("")],
  ])("refuses a path parameter that names no one resource (%s), and sends nothing", async (_, call) => {
    const { clavia, client } = setUp();

    await expect(call(client)).rejects.toThrow(TypeError);
    expect(clavia.seen).toHaveLength(0);
  });

  it("sends an encoded dot-segment as the literal it is", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/%252e%252e", () => Response.json(USER));

    await client.users.get("%2e%2e");

    expect(clavia.requests("/api/v1/users/%252e%252e")).toHaveLength(1);
  });

  it("reaches a Management API served under a path", async () => {
    const { clavia, client } = setUp({}, { baseUrl: "https://management.example.com/clavia/api/v1/" });
    clavia.on("GET", "/clavia/api/v1/users/usr_1", () => Response.json(USER));

    await expect(client.users.get("usr_1")).resolves.toEqual(USER);
  });

  it("resolves with nothing for a 204", async () => {
    const { clavia, client } = setUp();
    clavia.on("DELETE", "/api/v1/users/usr_1", () => new Response(null, { status: 204 }));

    await expect(client.users.delete("usr_1")).resolves.toBeUndefined();
  });

  it("sends bytes in their own type, and reads bytes back", async () => {
    const { clavia, client } = setUp();
    clavia.on("PUT", "/api/v1/clients/app/logo", () => new Response(null, { status: 204 }));
    clavia.on(
      "GET",
      "/api/v1/clients/app/logo",
      () => new Response(new Uint8Array([137, 80, 78, 71]), { headers: { "Content-Type": "image/png" } }),
    );
    clavia.on("POST", "/api/v1/jobs/users-imports", () =>
      Response.json({ id: "job_1", type: "users_import", status: "pending" }, { status: 202 }),
    );

    await client.clients.setLogo("app", new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" }));
    const logo = await client.clients.getLogo("app");
    await client.users.import('{"email":"ada@example.com"}\n', { connection: "password" });

    const [put] = clavia.requests("/api/v1/clients/app/logo");
    expect(put?.headers.get("Content-Type")).toBe("image/png");
    expect(logo.type).toBe("image/png");
    expect(new Uint8Array(await logo.arrayBuffer())).toEqual(new Uint8Array([137, 80, 78, 71]));
    const [imported] = clavia.requests("/api/v1/jobs/users-imports");
    expect(imported?.headers.get("Content-Type")).toBe("application/x-ndjson");
    expect(imported?.body).toBe('{"email":"ada@example.com"}\n');
    expect(imported?.url.searchParams.get("connection")).toBe("password");
  });

  it("follows no redirect", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () =>
      Response.redirect("https://elsewhere.example.com/api/v1/users/usr_1", 302),
    );

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBe(302);
    expect(clavia.requests("/api/v1/users/usr_1")[0]?.redirect).toBe("manual");
    expect(clavia.seen.some((request) => request.url.hostname === "elsewhere.example.com")).toBe(false);
  });
});

describe("the token", () => {
  it("is kept until a minute before it expires", async () => {
    const { clavia, client, time } = setUp({ expiresIn: 300 });
    clavia.on("GET", "/api/v1/users/usr_1", () => Response.json(USER));

    await client.users.get("usr_1");
    time.advance(239_000);
    await client.users.get("usr_1");
    expect(clavia.issued).toBe(1);

    time.advance(1_000);
    await client.users.get("usr_1");

    expect(clavia.issued).toBe(2);
    expect(clavia.requests("/api/v1/users/usr_1").map((request) => request.headers.get("Authorization"))).toEqual([
      "Bearer token-1",
      "Bearer token-1",
      "Bearer token-2",
    ]);
  });

  it("is not kept when it expires within the minute", async () => {
    const { clavia, client } = setUp({ expiresIn: 30 });
    clavia.on("GET", "/api/v1/users/usr_1", () => Response.json(USER));

    await client.users.get("usr_1");
    await client.users.get("usr_1");

    expect(clavia.issued).toBe(2);
  });

  it("is fetched once for calls made at the same time", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () => Response.json(USER));

    await Promise.all(Array.from({ length: 10 }, () => client.users.get("usr_1")));

    expect(clavia.requests("/.well-known/openid-configuration")).toHaveLength(1);
    expect(clavia.requests("/oauth2/token")).toHaveLength(1);
    expect(clavia.requests("/api/v1/users/usr_1")).toHaveLength(10);
  });

  it("is renewed once on a 401, and the call sent again with its body", async () => {
    const { clavia, client } = setUp();
    let calls = 0;
    clavia.on("POST", "/api/v1/users", () => {
      calls += 1;

      return calls === 1 ? bearerError("invalid_token") : Response.json(USER, { status: 201 });
    });

    await expect(client.users.create({ email: "ada@example.com" })).resolves.toEqual(USER);

    const sent = clavia.requests("/api/v1/users");
    expect(sent.map((request) => request.headers.get("Authorization"))).toEqual(["Bearer token-1", "Bearer token-2"]);
    expect(sent.map((request) => request.body)).toEqual(['{"email":"ada@example.com"}', '{"email":"ada@example.com"}']);
  });

  it("is renewed only once: a second 401 is the caller's", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () => bearerError("invalid_token"));

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBe(401);
    expect(error.title).toBe("invalid_token");
    expect(error.challenge).toBe('Bearer error="invalid_token"');
    expect(clavia.requests("/api/v1/users/usr_1")).toHaveLength(2);
    expect(clavia.issued).toBe(2);
  });

  it("is renewed once for several calls refused with it", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", (request) =>
      request.headers.get("Authorization") === "Bearer token-1" ? bearerError("invalid_token") : Response.json(USER),
    );

    await Promise.all(Array.from({ length: 5 }, () => client.users.get("usr_1")));

    expect(clavia.issued).toBe(2);
  });

  it("is not renewed when the API asks for a stronger sign-in", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () =>
      bearerError("insufficient_user_authentication", ', acr_values="urn:clavia:acr:mfa"'),
    );

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBe(401);
    expect(error.title).toBe("insufficient_user_authentication");
    expect(error.challenge).toContain('acr_values="urn:clavia:acr:mfa"');
    expect(clavia.requests("/api/v1/users/usr_1")).toHaveLength(1);
    expect(clavia.issued).toBe(1);
  });

  it("refused by the issuer is a ManagementError with its code, and no call is made", async () => {
    const { clavia, client } = setUp({
      token: () =>
        Response.json(
          { error: "invalid_client", error_description: "The secret for machine is wrong." },
          { status: 400 },
        ),
    });

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBe(400);
    expect(error.title).toBe("invalid_client");
    expect(error.message).not.toContain("secret for machine");
    expect(clavia.requests("/api/v1/users/usr_1")).toHaveLength(0);
  });

  it("is not asked of an issuer whose discovery document names another", async () => {
    const { clavia, client } = setUp({ issuer: "https://evil.example.com" });

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBeNull();
    expect(clavia.requests("/oauth2/token")).toHaveLength(0);
  });

  it("asks discovery again after it failed", async () => {
    const { clavia } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () => Response.json(USER));
    const fetch = clavia.fetch;
    let first = true;
    const flaky: typeof globalThis.fetch = (input, init) => {
      if (first) {
        first = false;

        return Promise.reject(new TypeError("fetch failed"));
      }

      return fetch(input, init);
    };
    const flakyClient = createManagementClient({
      issuer: ISSUER,
      baseUrl: BASE_URL,
      audience: AUDIENCE,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      fetch: flaky,
    });

    expect((await refusal(flakyClient.users.get("usr_1"))).status).toBeNull();
    await expect(flakyClient.users.get("usr_1")).resolves.toEqual(USER);
  });
});

describe("a refusal", () => {
  it("is the problem document, as a tagged ManagementError", async () => {
    const { clavia, client } = setUp();
    clavia.on("POST", "/api/v1/users", () =>
      problem(400, "Bad Request", "The request does not match the contract.", {
        errors: [
          { pointer: "/email", detail: "Not an address." },
          { parameter: "page", detail: "Too large." },
        ],
      }),
    );

    const error = await refusal(client.users.create({ email: "not-an-address" }));

    expect(error._tag).toBe("ManagementError");
    expect(isClaviaError(error)).toBe(true);
    expect(error).toMatchObject({
      status: 400,
      type: "about:blank",
      title: "Bad Request",
      detail: "The request does not match the contract.",
      errors: [
        { pointer: "/email", detail: "Not an address." },
        { parameter: "page", detail: "Too large." },
      ],
      retryAfter: null,
    });
  });

  it("keeps the line of a violation in a text read line by line, a tenant's stylesheet", async () => {
    const { clavia, client } = setUp();
    clavia.on("PUT", "/api/v1/branding/css", () =>
      problem(422, "Unprocessable Content", "The request is refused.", {
        errors: [
          { pointer: "/css", line: 2, detail: "This at-rule is not allowed." },
          { pointer: "/css", line: "2", detail: "A line that is no number is left out." },
        ],
      }),
    );

    const error = await refusal(client.branding.setCustomCss({ css: "a { color: red; }\n@import url(x);" }));

    expect(error.errors).toEqual([
      { pointer: "/css", line: 2, detail: "This at-rule is not allowed." },
      { pointer: "/css", detail: "A line that is no number is left out." },
    ]);
  });

  it("names its status alone when the answer is no problem document", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () => new Response("<html>bad gateway</html>", { status: 502 }));

    const error = await refusal(client.users.get("usr_1"));

    expect(error).toMatchObject({ status: 502, type: "about:blank", errors: [], detail: undefined });
  });

  it.each([
    ["delay-seconds", "30", 30],
    ["an HTTP-date", "Sat, 28 Nov 2026 12:00:45 GMT", 45],
    ["nothing readable", "soon", null],
  ])("of a 429 carries Retry-After given as %s", async (_, header, seconds) => {
    const { clavia, client } = setUp();
    clavia.on("POST", "/api/v1/users/usr_1/password-reset", () => {
      const response = problem(429, "Too Many Requests", "A sending limit is reached.");
      response.headers.set("Retry-After", header);

      return response;
    });

    const error = await refusal(client.users.sendPasswordLink("usr_1"));

    expect(error.status).toBe(429);
    expect(error.retryAfter).toBe(seconds);
    expect(clavia.requests("/api/v1/users/usr_1/password-reset")).toHaveLength(1);
  });

  it("is not retried", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () => problem(503, "Service Unavailable", "Down."));

    await refusal(client.users.get("usr_1"));

    expect(clavia.requests("/api/v1/users/usr_1")).toHaveLength(1);
  });

  it("with no answer at all has no status", async () => {
    const { client } = setUp(
      {},
      {
        fetch: () => Promise.reject(new TypeError("fetch failed")),
      },
    );

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBeNull();
    expect(error.cause).toBeInstanceOf(TypeError);
  });

  it("of a call aborted has no status", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () => Response.json(USER));
    const controller = new AbortController();
    controller.abort();

    const error = await refusal(client.users.get("usr_1", { signal: controller.signal }));

    expect(error.status).toBeNull();
    expect(clavia.requests("/api/v1/users/usr_1")).toHaveLength(0);
  });

  it("never carries the secret or the token", async () => {
    const { clavia, client } = setUp();
    clavia.on("GET", "/api/v1/users/usr_1", () => bearerError("invalid_token"));

    const error = await refusal(client.users.get("usr_1"));
    const shown = JSON.stringify(error) + error.message + String(error.stack);

    expect(shown).not.toContain(CLIENT_SECRET);
    expect(shown).not.toContain("token-1");
  });
});
