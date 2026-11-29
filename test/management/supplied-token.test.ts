// The Management API called with a token the application supplies, such as the signed-in person's.

import { describe, expect, it } from "vitest";

import { createManagementClient, ManagementError, type ManagementClientOptions } from "../../src/management/index.js";
import { BASE_URL, bearerError, FakeClavia, ISSUER } from "../support/fake-clavia.js";

const USER = { id: "usr_1", email: "ada@example.com" };

function setUp(accessToken: () => string | Promise<string>) {
  const clavia = new FakeClavia();
  const client = createManagementClient({ baseUrl: BASE_URL, accessToken, fetch: clavia.fetch });

  return { clavia, client };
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

describe("a client acting with a supplied token", () => {
  it("sends the token it is given, asked again before every call, and takes no token itself", async () => {
    let calls = 0;
    const { clavia, client } = setUp(() => {
      calls += 1;

      return `person-token-${String(calls)}`;
    });
    clavia.on("GET", "/api/v1/users/usr_1", () => Response.json(USER));

    await client.users.get("usr_1");
    await client.users.get("usr_1");

    expect(clavia.requests("/api/v1/users/usr_1").map((request) => request.headers.get("Authorization"))).toEqual([
      "Bearer person-token-1",
      "Bearer person-token-2",
    ]);
    expect(clavia.requests("/oauth2/token")).toHaveLength(0);
    expect(clavia.requests("/.well-known/openid-configuration")).toHaveLength(0);
  });

  it("takes a token from a promise", async () => {
    const { clavia, client } = setUp(() => Promise.resolve("person-token"));
    clavia.on("GET", "/api/v1/users/usr_1", () => Response.json(USER));

    await expect(client.users.get("usr_1")).resolves.toEqual(USER);
    expect(clavia.requests("/api/v1/users/usr_1")[0]?.headers.get("Authorization")).toBe("Bearer person-token");
  });

  it("does not retry a 401: the token is the application's to renew", async () => {
    let calls = 0;
    const { clavia, client } = setUp(() => {
      calls += 1;

      return "person-token";
    });
    clavia.on("GET", "/api/v1/users/usr_1", () => bearerError("invalid_token"));

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBe(401);
    expect(error.title).toBe("invalid_token");
    expect(clavia.requests("/api/v1/users/usr_1")).toHaveLength(1);
    expect(calls).toBe(1);
  });

  it("carries a step-up challenge on the error, for the person to sign in again at the level asked", async () => {
    const { clavia, client } = setUp(() => "person-token");
    clavia.on("GET", "/api/v1/users/usr_1", () =>
      bearerError("insufficient_user_authentication", ', acr_values="urn:clavia:acr:mfa"'),
    );

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBe(401);
    expect(error.challenge).toContain('acr_values="urn:clavia:acr:mfa"');
  });

  it("keeps the path-parameter and redirect rules", async () => {
    const { clavia, client } = setUp(() => "person-token");
    clavia.on("GET", "/api/v1/users/usr_1", () =>
      Response.redirect("https://elsewhere.example.com/api/v1/users/usr_1", 302),
    );

    await expect(client.users.endSession("usr_1", "..")).rejects.toThrow(TypeError);
    expect((await refusal(client.users.get("usr_1"))).status).toBe(302);
    expect(clavia.requests("/api/v1/users/usr_1")[0]?.redirect).toBe("manual");
  });

  it.each([
    ["throws", () => Promise.reject(new Error("Not signed in."))],
    ["gives an empty token", () => ""],
    ["gives no token", () => undefined as unknown as string],
  ])("rejects with a ManagementError without status when the function %s, and sends nothing", async (_, token) => {
    const { clavia, client } = setUp(token);

    const error = await refusal(client.users.get("usr_1"));

    expect(error.status).toBeNull();
    expect(clavia.seen).toHaveLength(0);
  });

  it("keeps the error the function throws as the cause, or a ManagementError as it is", async () => {
    const reason = new Error("Not signed in.");
    const own = new ManagementError({ status: 401, title: "Signed out" });

    expect((await refusal(setUp(() => Promise.reject(reason)).client.users.get("usr_1"))).cause).toBe(reason);
    expect(await refusal(setUp(() => Promise.reject(own)).client.users.get("usr_1"))).toBe(own);
  });

  it.each([
    ["an issuer", { issuer: ISSUER }],
    ["client credentials", { clientId: "machine", clientSecret: "secret" }],
    ["scopes", { scopes: ["read:users"] }],
  ])("refuses %s beside a supplied token", (_, machine) => {
    expect(() =>
      createManagementClient({
        baseUrl: BASE_URL,
        accessToken: () => "person-token",
        ...machine,
      } as unknown as ManagementClientOptions),
    ).toThrow(/pass one or the other/);
  });

  it("refuses an accessToken that is no function", () => {
    expect(() =>
      createManagementClient({ baseUrl: BASE_URL, accessToken: "person-token" } as unknown as ManagementClientOptions),
    ).toThrow(/accessToken is a function/);
  });

  it("keeps the base URL rules", () => {
    expect(() =>
      createManagementClient({ baseUrl: "http://management.example.com/api/v1", accessToken: () => "t" }),
    ).toThrow(/baseUrl must be https/);
  });
});
